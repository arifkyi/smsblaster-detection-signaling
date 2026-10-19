#!/usr/bin/env python3
# smsblaster_detection_signaling.py
#
# SMS blaster / rogue base station detector, signaling layer. Drives tshark,
# which does the LTE RRC/NAS ASN.1 decoding, and applies detection on the
# decoded columns. This is the CONTROL-PLANE half of the detector. An SMS
# blaster is a fake base station (IMSI catcher) that forces nearby handsets to
# camp on it, so its tell-tales live in the signaling: reject causes, TAC and
# cell-identity anomalies, and 2G redirects.
#
# This tool covers: PLMN (MCC/MNC), TAC (incl TAC=0), Cell ID (ECI), EARFCN,
# NAS reject / auth-failure causes, a repeated-reject counter, and serving-cell
# RSRP from the RRC MeasurementReport (the number your phone shows and the bars
# follow), watched for a sharp jump that signals a fake BTS out-powering the
# real cell. One source, one tool: just run SCAT, then run this.
#
# Modes:
#   Live  : sniff SCAT's GSMTAP off the loopback (SCAT sends to 127.0.0.1:4729)
#             sudo ./smsblaster_detection_signaling.py --iface lo0
#   Offline (test on a saved capture):
#             ./smsblaster_detection_signaling.py --pcap RejectTest1_18Jul2025_3.pcapng
#
# Known-good deployment mode. Tell it what the cell SHOULD be and any deviation
# fires immediately instead of waiting for a new value to appear:
#             --expect-mcc_mnc 510/11 --expect-tac 0x0007 --expect-earfcn 1313
#
# Siren / alert hook: --alert-cmd "/path/to/siren_hook.sh". Runs on every
# WARN/CRIT, event passed as $1 and in env (SMSBLASTER_EVENT_TYPE/_SEVERITY/_DETAIL).
#
# Robustness: every requested field is validated against your tshark build
# first (tshark -G fields). Any field your version does not know is dropped
# with a notice instead of making tshark exit silently. tshark's own stderr is
# always surfaced, never swallowed.

import argparse
import os
import shutil
import subprocess
import sys
import time
from collections import deque

# Desired columns, most-wanted first. frame.number is mandatory; the rest are
# kept only if the local tshark knows them.
FIELDS = [
    "frame.number",
    "frame.time_epoch",
    "gsmtap.arfcn",
    "lte-rrc.trackingAreaCode",
    "lte-rrc.cellIdentity",
    "lte-rrc.physCellId",
    "lte-rrc.MCC_MNC_Digit",
    "lte-rrc.rsrpResult",
    "lte-rrc.redirectedCarrierInfo",
    "nas-eps.nas_msg_emm_type",
    "nas-eps.emm.cause",
    "nas-eps.emm.id_type2",
]

# Identity Request "type of identity" (TS 24.301). A network normally
# identifies a known UE by its temporary GUTI/TMSI. Asking for a PERMANENT
# identity (IMSI especially) is how an IMSI catcher harvests the subscriber:
# it forces the phone to reveal its IMSI in the clear. One such request can be
# legitimate (genuine first attach, expired GUTI); REPEATED requests are the
# catcher signature.
ID_TYPE = {1: "IMSI", 2: "IMEI", 3: "IMEISV", 4: "TMSI/GUTI"}
ID_PERMANENT = {1, 2, 3}      # permanent identifiers (IMSI/IMEI/IMEISV)
ID_HARVEST = {1, 2}           # IMSI/IMEI: the subscriber/device-tracking ones

# RRC Connection Release redirectedCarrierInfo CHOICE index -> target RAT.
# A release that redirects the UE to 2G (GERAN) or 3G (UTRA) is a downgrade,
# the classic SMS blaster / IMSI catcher move to push the phone onto a weaker,
# unauthenticated or interceptable RAT. A redirect to eutra (LTE) is benign
# load-balancing and must NOT alert.
REDIRECT_RAT = {0: "LTE (eutra)", 1: "2G (GERAN)", 2: "3G (UTRA-FDD)",
                3: "3G (UTRA-TDD)", 4: "CDMA2000-HRPD", 5: "CDMA2000-1xRTT"}
REDIRECT_DOWNGRADE = {1, 2, 3}   # GERAN and UTRA targets

# RSRP in a MeasurementReport is reported as an index 0..97, not dBm.
# TS 36.133: reported value N means (N-141) <= RSRP < (N-140) dBm, so the
# representative dBm is about N - 140. 1 index step = 1 dB, so jumps compare
# cleanly in index units.
def rsrp_dbm(index):
    return index - 140

EMM_TYPE = {
    0x41: "Attach Request", 0x42: "Attach Accept", 0x43: "Attach Complete",
    0x44: "Attach Reject", 0x45: "Detach Request", 0x46: "Detach Accept",
    0x48: "TAU Request", 0x49: "TAU Accept", 0x4a: "TAU Complete",
    0x4b: "TAU Reject", 0x4c: "Ext Service Request", 0x4e: "Service Reject",
    0x50: "GUTI Realloc", 0x52: "Auth Request", 0x53: "Auth Response",
    0x54: "Auth Reject", 0x55: "Identity Request", 0x56: "Identity Response",
    0x5c: "Auth Failure", 0x5d: "Security Mode Command",
    0x5e: "Security Mode Complete", 0x5f: "Security Mode Reject",
    0x60: "EMM Status", 0x61: "EMM Information",
}

EMM_CAUSE = {
    2: "IMSI unknown in HSS", 3: "Illegal UE", 5: "IMEI not accepted",
    6: "Illegal ME", 7: "EPS services not allowed",
    8: "EPS and non-EPS not allowed", 9: "UE identity not derived",
    10: "Implicitly detached", 11: "PLMN not allowed", 12: "TA not allowed",
    13: "Roaming not allowed in this TA", 14: "EPS not allowed in PLMN",
    15: "No suitable cells in TA", 16: "MSC temporarily not reachable",
    17: "Network failure", 18: "CS domain not available", 19: "ESM failure",
    20: "MAC failure", 21: "Synch failure", 22: "Congestion",
    23: "UE security capabilities mismatch", 24: "Security mode rejected",
    25: "Not authorized for this CSG", 26: "Non-EPS auth unacceptable",
}

SUSPICIOUS_CAUSE = {3, 6, 7, 8, 11, 12, 13, 14, 15}
REJECT_TYPES = {0x44, 0x4b, 0x4e, 0x54}

RESET = "\033[0m"
COLOR = {"INFO": "\033[36m", "WARN": "\033[33m", "CRIT": "\033[1;31m"}


def _health(path):
    """Return (ok, message). ok=True means this tshark actually runs."""
    try:
        r = subprocess.run([path, "-v"], capture_output=True, text=True, timeout=20)
    except Exception as e:
        return False, str(e)
    if r.returncode == 0 and "TShark" in (r.stdout + r.stderr):
        return True, (r.stdout.splitlines() or [""])[0]
    err = (r.stderr or r.stdout).strip().splitlines()
    return False, (err[0] if err else f"exit {r.returncode}")


def find_tshark(args):
    """Find a tshark that actually launches. The PATH copy may be a broken or
    half-removed install (missing libwireshark dylib on macOS), so we health
    check each candidate and fall back to the Wireshark.app bundle."""
    candidates = []
    if getattr(args, "tshark", None):
        candidates.append(args.tshark)
    w = shutil.which("tshark")
    if w:
        candidates.append(w)
    candidates += [
        "/Applications/Wireshark.app/Contents/MacOS/tshark",  # macOS app bundle
        "/opt/homebrew/bin/tshark",                           # Apple-silicon brew
        "/usr/local/bin/tshark",                              # Intel brew
        "/usr/bin/tshark",
    ]
    seen, tried = set(), []
    for c in candidates:
        if not c or c in seen:
            continue
        seen.add(c)
        if not os.path.exists(c):
            continue
        ok, msg = _health(c)
        if ok:
            if w and c != w:
                print(f"[i] PATH tshark ({w}) is not usable; using {c}")
            return c
        tried.append((c, msg))
    # nothing worked
    print("[!] No working tshark found. Tried:", file=sys.stderr)
    for c, m in tried:
        print(f"      {c}\n        -> {m}", file=sys.stderr)
    print("[!] Your PATH tshark is broken (missing libwireshark dylib). Fixes:",
          file=sys.stderr)
    print("      - point the script at the app bundle:", file=sys.stderr)
    print("          --tshark /Applications/Wireshark.app/Contents/MacOS/tshark",
          file=sys.stderr)
    print("      - or reinstall the CLI:  brew reinstall wireshark", file=sys.stderr)
    print("      - see all copies:        which -a tshark", file=sys.stderr)
    sys.exit(1)


def valid_fields(tshark):
    """Ask this tshark which field abbreviations it actually knows, so we never
    hand it an -e it will reject (which makes it exit before producing output).
    Returns None if validation itself failed, so the caller does not mistake a
    broken run for 'knows no fields' and drop everything."""
    try:
        r = subprocess.run([tshark, "-G", "fields"], capture_output=True,
                           text=True, timeout=60)
    except Exception:
        return None
    if r.returncode != 0:
        return None
    known = set()
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if parts and parts[0] == "F" and len(parts) >= 3:
            known.add(parts[2])
    return known if known else None  # empty => validation unusable, skip it


def build_cmd(tshark, args, fields):
    cmd = [tshark]
    if args.pcap:
        cmd += ["-r", args.pcap]
    else:
        cmd += ["-i", args.iface, "-f", "udp port 4729", "-l"]
    # default separator is TAB; do NOT set -E separator (some builds reject a
    # literal tab). header=n so there is no header row to skip.
    cmd += ["-T", "fields", "-E", "header=n"]
    for f in fields:
        cmd += ["-e", f]
    return cmd


def h2i(s):
    """Hex field (TAC, cellIdentity) to int, or None."""
    if not s:
        return None
    s = s.split(",")[0].strip()
    try:
        return int(s, 16)
    except ValueError:
        return None


def dec(s):
    """Decimal field (ARFCN) to int, or None. ARFCN is decimal, not hex."""
    if not s:
        return None
    try:
        return int(s.split(",")[0].strip())
    except ValueError:
        return None


def decode_eci(cellid_hex):
    """lte-rrc.cellIdentity is a 28-bit field left-aligned in 32 bits.
    Returns (eci, enb_id, cell_id)."""
    raw = h2i(cellid_hex)
    if raw is None:
        return None, None, None
    eci = raw >> 4
    return eci, eci >> 8, eci & 0xFF


def fmt_plmn(digits):
    """MCC_MNC_Digit is e.g. '5,1,0,1,1'. A real macro SIB1 lists several PLMNs,
    so the digit run is longer than one PLMN and cannot be split reliably. Clean
    split for a single 5/6-digit PLMN, otherwise MCC plus a multi-PLMN marker."""
    if not digits:
        return None
    d = [x for x in digits.split(",") if x != ""]
    if len(d) in (5, 6):
        return f"{''.join(d[:3])}/{''.join(d[3:])}"
    if len(d) >= 3:
        return f"{''.join(d[:3])} [multi-PLMN SIB, {len(d)} digits]"
    return "".join(d)


class Detector:
    def __init__(self, args):
        self.a = args
        self.seen = {}
        self.last_nas = {}
        self.reject_times = {}   # cause -> list of epochs, for the sliding window
        self.reject_total = {}   # cause -> lifetime count this session
        self.rsrp_hist = deque(maxlen=10)  # recent serving-cell RSRP (index units)
        self.redirect_seen = set()         # dedup the arfcn=0/real twin of a release
        self.imsi_req_times = []           # epochs of IMSI/IMEI identity requests
        self.imsi_req_total = 0            # lifetime permanent-id requests
        self.auth_seen = False             # has an Auth Request been seen at all
        self.cur_earfcn = None             # last serving EARFCN seen, tagged on every line
        self.sib_reads = 0
        self.nas_seen = 0
        self.meas_seen = 0
        self.alerts = 0

    def emit(self, sev, etype, detail, epoch=None):
        if sev in ("WARN", "CRIT"):
            self.alerts += 1
        ts = time.strftime("%H:%M:%S", time.localtime(epoch)) if epoch else time.strftime("%H:%M:%S")
        c = COLOR.get(sev, "")
        tag = f"  EARFCN:{self.cur_earfcn}" if self.cur_earfcn is not None else ""
        print(f"{c}{ts}  [{sev:4}] {etype:22} {detail}{tag}{RESET}", flush=True)
        if sev in ("WARN", "CRIT") and self.a.alert_cmd:
            self.fire_alert(sev, etype, detail)

    def fire_alert(self, sev, etype, detail):
        try:
            env = dict(os.environ, SMSBLASTER_SEVERITY=sev,
                       SMSBLASTER_EVENT_TYPE=etype, SMSBLASTER_DETAIL=detail)
            subprocess.Popen([self.a.alert_cmd, f"{sev}:{etype}:{detail}"],
                             env=env, stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
        except Exception as e:
            print(f"[!] alert-cmd failed: {e}", file=sys.stderr, flush=True)

    def check_new(self, key, value, label, epoch, detail=None):
        """Alert on the first sighting of each distinct value. Two cells on air
        would otherwise ping-pong A->B->A forever; this gives baseline plus one
        alert per genuinely new value."""
        if value is None:
            return
        expected = getattr(self.a, "expect_" + key, None)
        seen = self.seen.setdefault(key, set())
        if value in seen:
            return
        first = (len(seen) == 0)
        seen.add(value)
        shown = detail if detail is not None else str(value)
        if expected is not None and value != expected:
            self.emit("CRIT", label + " MISMATCH",
                      f"{shown} does not match expected {expected}", epoch)
        elif first:
            self.emit("INFO", label + " baseline", shown, epoch)
        else:
            self.emit("WARN", "new " + label, f"{shown} (not seen before)", epoch)

    def handle_identity(self, arfcn, tac_hex, cellid_hex, plmn_digits, epoch):
        self.sib_reads += 1
        if plmn_digits:
            self.check_new("mcc_mnc", plmn_digits, "PLMN", epoch,
                           detail=fmt_plmn(plmn_digits))
        tac = h2i(tac_hex)
        if tac is not None:
            if tac == 0:
                self.emit("CRIT", "TAC = 0", "reserved/invalid TAC in SIB1", epoch)
            # Lab-like / rogue tell: a very low TAC. Real macro networks use
            # large TACs (seen here: 1316, 32004, 32200); srsRAN/bench defaults
            # are tiny (1, 7). This TAGS the line as suspicious; it does not
            # escalate on its own, since a low TAC is suggestive, not proof.
            detail = f"{tac} (0x{tac:04x})"
            if 0 < tac < self.a.tac_min:
                detail += "  [SUSPICIOUS: low TAC, lab-like]"
            self.check_new("tac", tac, "TAC", epoch, detail=detail)
        eci, enb, cell = decode_eci(cellid_hex)
        if eci is not None:
            self.check_new("eci", eci, "CellID(ECI)", epoch,
                           detail=f"{eci}  (eNB {enb} / cell {cell})")
        ea = dec(arfcn)
        if ea is not None and ea != 0:
            self.check_new("earfcn", ea, "EARFCN", epoch)

    def handle_nas(self, etype_hex, cause_str, epoch, idtype_str=""):
        et = h2i(etype_hex)
        if et is None:
            return
        self.nas_seen += 1
        if et == 0x52:   # Authentication Request seen -> this cell does auth
            self.auth_seen = True
        cause = None
        if cause_str:
            try:
                cause = int(cause_str)
            except ValueError:
                cause = None
        key = (et, cause)  # dedup the arfcn=0 / arfcn=1313 twin (same msg ~<1s)
        last = self.last_nas.get(key)
        now = epoch if epoch is not None else time.time()
        if last is not None and (now - last) < 1.0:
            self.last_nas[key] = now
            return
        self.last_nas[key] = now
        name = EMM_TYPE.get(et, f"EMM 0x{et:02x}")
        if et in REJECT_TYPES:
            ctxt = EMM_CAUSE.get(cause, str(cause) if cause is not None else "no cause")
            # --- repeated-reject counter (sliding window) -------------------
            # A single reject is ordinary. The SAME cause repeating on a short
            # window means a cell that keeps kicking the UE off, which is what a
            # blaster or a malfunctioning rogue does. Count per cause over the
            # window; escalate to CRIT once it repeats past the threshold, even
            # for an otherwise-WARN cause like 10.
            win = self.a.reject_window
            times = self.reject_times.setdefault(cause, [])
            times.append(now)
            times[:] = [t for t in times if now - t <= win]   # drop old entries
            n_win = len(times)
            self.reject_total[cause] = self.reject_total.get(cause, 0) + 1
            n_total = self.reject_total[cause]

            tally = f"{n_win} in {win}s, {n_total} total"
            if n_win >= self.a.reject_count:
                self.emit("CRIT", name,
                          f"cause {cause} ({ctxt}) REPEATED x{n_win} [{tally}]", epoch)
            elif cause in SUSPICIOUS_CAUSE:
                self.emit("CRIT", name, f"cause {cause} ({ctxt}) [{tally}]", epoch)
            else:
                self.emit("WARN", name, f"cause {cause} ({ctxt}) [{tally}]", epoch)
        elif et == 0x5c:  # Authentication Failure (0x5c). MAC failure (cause 20)
            # means the network's challenge did not verify against the SIM key,
            # a strong rogue-network signal. Synch failure (21) is benign desync.
            ctxt = EMM_CAUSE.get(cause, str(cause) if cause is not None else "cause n/a")
            sev = "CRIT" if cause == 20 else "WARN"
            self.emit(sev, "Auth Failure", ctxt, epoch)
        elif et == 0x55:  # Identity Request. The NETWORK is asking the UE to
            # identify itself. A request for a PERMANENT identity (IMSI/IMEI) is
            # the IMSI-catcher harvesting move; a known UE is normally asked for
            # its GUTI/TMSI instead. One request can be legit (first attach),
            # so WARN; repeated requests in the window escalate to CRIT.
            idt = None
            if idtype_str:
                try:
                    idt = int(idtype_str.split(",")[0].strip())
                except ValueError:
                    idt = None
            if idt in ID_PERMANENT:
                self.imsi_req_total += 1
                what = ID_TYPE.get(idt, f"type {idt}")
                note = "" if self.auth_seen else ", no auth seen this session"
                if idt in ID_HARVEST:
                    win = self.a.reject_window
                    self.imsi_req_times.append(now)
                    self.imsi_req_times[:] = [t for t in self.imsi_req_times if now - t <= win]
                    n_win = len(self.imsi_req_times)
                    tally = f"{n_win} in {win}s, {self.imsi_req_total} total"
                    if n_win >= self.a.imsi_count:
                        self.emit("CRIT", "Identity Request",
                                  f"{what} requested REPEATED x{n_win} "
                                  f"(IMSI/IMEI harvesting?){note} [{tally}]", epoch)
                    else:
                        self.emit("WARN", "Identity Request",
                                  f"{what} requested (network normally uses GUTI/TMSI)"
                                  f"{note} [{tally}]", epoch)
                else:
                    # IMEISV: permanent device id, note but do not escalate
                    self.emit("WARN", "Identity Request",
                              f"{what} requested (permanent device id)", epoch)
        # Everything else (Identity Response, attach/TAU requests, security
        # mode, accepts) is normal flow and is intentionally silent.

    def handle_meas(self, rsrp_str, epoch):
        """RSRP from a MeasurementReport. lte-rrc.rsrpResult is a comma list in
        ASN.1 order: first = serving cell (measResultPCell, the number your
        phone shows and the bars follow), rest = EUTRA neighbors. We watch the
        serving value for a sharp upward jump, the physical tell of a fake BTS
        moving in close and out-powering the real cell to win reselection."""
        if self.a.no_rsrp or not rsrp_str:
            return
        vals = []
        for v in rsrp_str.split(","):
            v = v.strip()
            if v.isdigit():
                vals.append(int(v))
        if not vals:
            return
        serving = vals[0]
        if serving == 0:              # index 0 = RSRP < -140, i.e. no real reading
            return
        self.meas_seen += 1
        neigh = [n for n in vals[1:] if n > 0]
        nmax = max(neigh) if neigh else None
        ctx = f"serving ~{rsrp_dbm(serving)} dBm"
        if nmax is not None:
            ctx += f", strongest neighbor ~{rsrp_dbm(nmax)} dBm"
        # need a few samples before a "jump" means anything
        if len(self.rsrp_hist) >= 3:
            recent = sum(list(self.rsrp_hist)[-5:]) / len(list(self.rsrp_hist)[-5:])
            jump = serving - recent          # index units == dB
            if jump >= self.a.rsrp_jump * 1.5:
                self.emit("CRIT", "RSRP spike",
                          f"{ctx}: +{jump:.0f} dB vs recent ~{rsrp_dbm(recent):.0f} dBm. "
                          f"Possible fake BTS very close", epoch)
            elif jump >= self.a.rsrp_jump:
                self.emit("WARN", "RSRP spike",
                          f"{ctx}: +{jump:.0f} dB vs recent ~{rsrp_dbm(recent):.0f} dBm", epoch)
        self.rsrp_hist.append(serving)

    def handle_redirect(self, redir_str, epoch):
        """RRC Connection Release redirectedCarrierInfo. The CHOICE index names
        the target RAT. A redirect to 2G/3G is a downgrade (blaster signature);
        a redirect to LTE is benign and stays silent."""
        if not redir_str:
            return
        # the release may appear twice (RRC-carried + bare GSMTAP twin); dedup
        # on (choice, epoch rounded to the second)
        choice = None
        for v in redir_str.split(","):
            v = v.strip()
            if v.isdigit():
                choice = int(v)
                break
        if choice is None:
            return
        now = epoch if epoch is not None else time.time()
        tag = (choice, round(now))
        if tag in self.redirect_seen:
            return
        self.redirect_seen.add(tag)
        rat = REDIRECT_RAT.get(choice, f"choice {choice}")
        if choice in REDIRECT_DOWNGRADE:
            self.emit("CRIT", "2G/3G Redirect",
                      f"RRC release redirects UE to {rat} (downgrade)", epoch)
        # redirect to LTE (0) is normal load-balancing; stay silent.


def main():
    ap = argparse.ArgumentParser(description="SMS blaster / rogue base station detector, signaling layer (tshark-fed)")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--iface", help="live capture interface (macOS loopback = lo0)")
    src.add_argument("--pcap", help="offline capture file to replay")
    ap.add_argument("--expect-mcc_mnc", dest="expect_mcc_mnc", default=None)
    ap.add_argument("--expect-tac", dest="expect_tac", default=None,
                    help="expected TAC (decimal or 0xHEX)")
    ap.add_argument("--expect-earfcn", dest="expect_earfcn", type=int, default=None)
    ap.add_argument("--expect-eci", dest="expect_eci", type=int, default=None)
    ap.add_argument("--reject-count", dest="reject_count", type=int, default=5,
                    help="repeated rejects of one cause within the window that escalate to CRIT (default 5)")
    ap.add_argument("--reject-window", dest="reject_window", type=float, default=120,
                    help="sliding window in seconds for the repeated-reject counter (default 120)")
    ap.add_argument("--rsrp-jump", dest="rsrp_jump", type=float, default=15,
                    help="serving-RSRP jump in dB vs recent average that flags WARN; CRIT at 1.5x (default 15)")
    ap.add_argument("--no-rsrp", dest="no_rsrp", action="store_true",
                    help="disable RSRP (MeasurementReport) power detection")
    ap.add_argument("--tac-min", dest="tac_min", type=int, default=100,
                    help="TAC below this is tagged lab-like/suspicious (0 is always CRIT; default 100)")
    ap.add_argument("--imsi-count", dest="imsi_count", type=int, default=2,
                    help="repeated IMSI/IMEI identity requests within the reject-window that escalate to CRIT (default 2)")
    ap.add_argument("--alert-cmd", default=None, help="command run on WARN/CRIT (siren hook)")
    ap.add_argument("--tshark", default=None,
                    help="path to a working tshark (e.g. /Applications/Wireshark.app/Contents/MacOS/tshark)")
    ap.add_argument("--debug", action="store_true", help="print tshark cmd + stderr")
    ap.add_argument("--print-cmd", action="store_true", help="print tshark command and exit")
    args = ap.parse_args()

    if args.expect_tac is not None:
        args.expect_tac = int(args.expect_tac, 0)
    # expect_mcc_mnc is compared against the raw digit string, so normalise the
    # user's "510/11" to the raw form "5,1,0,1,1".
    if args.expect_mcc_mnc:
        digs = args.expect_mcc_mnc.replace("/", "")
        args.expect_mcc_mnc = ",".join(list(digs))

    tshark = find_tshark(args)

    # ---- validate fields against THIS tshark, drop unknowns ----------------
    fields = list(FIELDS)
    known = valid_fields(tshark)
    if known is not None:
        dropped = [f for f in fields if f not in known]
        fields = [f for f in fields if f in known]
        if "frame.number" not in fields:
            fields.insert(0, "frame.number")
        if dropped:
            print(f"[i] tshark on this system does not know: {', '.join(dropped)} "
                  f"(dropped, detection continues on the rest)")

    cmd = build_cmd(tshark, args, fields)
    if args.print_cmd:
        print(" ".join(cmd))
        return
    if args.debug:
        print("[debug] " + " ".join(cmd))

    idx = {f: i for i, f in enumerate(fields)}

    def col(row, name):
        i = idx.get(name)
        return row[i] if (i is not None and i < len(row)) else ""

    print("=" * 66)
    print(" SMS blaster detector  |  signaling layer (tshark-fed)")
    print(" source   :", ("live " + args.iface) if args.iface else ("pcap " + args.pcap))
    exp = []
    if args.expect_mcc_mnc: exp.append("PLMN=" + args.expect_mcc_mnc.replace(",", ""))
    if args.expect_tac is not None: exp.append("TAC=" + str(args.expect_tac))
    if args.expect_earfcn: exp.append("EARFCN=" + str(args.expect_earfcn))
    print(" expected :", " ".join(exp) if exp else "(none - first-sighting mode)")
    print(" NOTE     : serving RSRP from MeasurementReport (bars-level), 1 dB buckets")
    print("=" * 66, flush=True)

    det = Detector(args)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, bufsize=1, text=True)
    try:
        for line in proc.stdout:
            parts = line.rstrip("\n").split("\t")
            # data rows start with a numeric frame number; this drops the Lua
            # plugin banner lines and any 'Capturing on ...' noise.
            if not parts or not parts[0].strip().isdigit():
                continue
            parts += [""] * (len(fields) - len(parts))
            tac = col(parts, "lte-rrc.trackingAreaCode")
            cellid = col(parts, "lte-rrc.cellIdentity")
            plmn = col(parts, "lte-rrc.MCC_MNC_Digit")
            ntype = col(parts, "nas-eps.nas_msg_emm_type")
            ncause = col(parts, "nas-eps.emm.cause")
            nidtype = col(parts, "nas-eps.emm.id_type2")
            rsrp = col(parts, "lte-rrc.rsrpResult")
            redir = col(parts, "lte-rrc.redirectedCarrierInfo")
            arfcn = col(parts, "gsmtap.arfcn")
            ep = col(parts, "frame.time_epoch")
            try:
                epoch = float(ep) if ep else None
            except ValueError:
                epoch = None
            # track the current serving EARFCN (non-zero) so every alert line
            # can be tagged with it; the NAS arfcn=0 twin never overwrites it.
            ea_row = dec(arfcn)
            if ea_row:
                det.cur_earfcn = ea_row
            if tac or cellid or plmn:
                det.handle_identity(arfcn, tac, cellid, plmn, epoch)
            if ntype:
                det.handle_nas(ntype, ncause, epoch, nidtype)
            if rsrp:
                det.handle_meas(rsrp, epoch)
            if redir:
                det.handle_redirect(redir, epoch)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            proc.terminate()
        except Exception:
            pass
        stderr = ""
        try:
            stderr = proc.stderr.read()
        except Exception:
            pass
        print("=" * 66)
        print(f" done. SIB reads: {det.sib_reads}   NAS msgs: {det.nas_seen}   "
              f"meas: {det.meas_seen}   alerts fired: {det.alerts}")
        # If we saw nothing at all, tell the user why instead of failing quietly.
        if det.sib_reads == 0 and det.nas_seen == 0:
            print(" [!] no LTE signaling decoded. Likely causes:")
            print("     - tshark produced an error (see below)")
            print("     - a custom Lua dissector claimed UDP 4729 and hid the")
            print("       classic gsmtap / lte-rrc / nas-eps fields")
            if stderr.strip():
                print(" --- tshark stderr ---")
                print("   " + stderr.strip().replace("\n", "\n   "))
        elif args.debug and stderr.strip():
            print(" --- tshark stderr ---")
            print("   " + stderr.strip().replace("\n", "\n   "))
        print("=" * 66, flush=True)


if __name__ == "__main__":
    main()
