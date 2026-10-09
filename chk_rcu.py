#!/usr/bin/env python3

import argparse
import re
from pykdump import *
from LinuxDump import percpu

MAX_JIFFIES_BITS = 64  # x86_64 kernels use 64-bit jiffies; adjust if needed
ULONG_MAX = (1 << 64) - 1
# RHEL 7/8 rcu_cpu_stall_reset() stores jiffies + ULONG_MAX/2.
STALL_RESET_BIAS = ULONG_MAX // 2
DEFAULT_STALL_TIMEOUT_SEC = 21

# rcu_state.gp_state, kernel/rcu/tree.h
GP_STATE_NAMES = (
    "IDLE",
    "WAIT_GPS",
    "DONE_GPS",
    "ONOFF",
    "INIT",
    "WAIT_FQS",
    "DOING_FQS",
    "CLEANUP",
    "CLEANED",
)

# ---------------------------------------------------------------------------
# ANSI colour helpers
# ---------------------------------------------------------------------------

class C:
    """ANSI colour codes. Use C.reset after every coloured print."""
    reset   = "\033[0m"
    bold    = "\033[1m"
    red     = "\033[31m"
    yellow  = "\033[33m"
    green   = "\033[32m"
    cyan    = "\033[36m"
    magenta = "\033[35m"
    white   = "\033[37m"

def cprint(colour, msg):
    print(f"{colour}{msg}{C.reset}")

def cfmt(colour, msg):
    return f"{colour}{msg}{C.reset}"

# ---------------------------------------------------------------------------
# sys parsing
# ---------------------------------------------------------------------------

def parse_sys():
    """Parse 'crash> sys' to obtain HZ, CPU count, panic time/msg, release."""
    out = exec_crash_command("sys")
    hz = None
    cpus = None
    panic_time = "Unknown"
    panic_message = "Unknown"
    kernel_version = "Unknown"

    for line in out.splitlines():
        line = line.strip()

        if hz is None:
            m = re.search(r'\bHZ:\s*(\d+)', line)
            if m:
                hz = int(m.group(1))

        # Three CPU formats, tried in order on every line until cpus is set.
        # FIX: previously the third pattern was nested inside an else of the
        # second, so it was only reached when the "0-N" pattern also failed.
        # Now all three are checked independently while cpus is still None.
        if cpus is None:
            m = re.search(r'\bCPUS:\s*(\d+)\b', line)
            if m:
                cpus = int(m.group(1))
        if cpus is None:
            m = re.search(r'\bCPUS:\s*0-(\d+)\b', line)
            if m:
                cpus = int(m.group(1)) + 1
        if cpus is None:
            # Some crash builds show "CPUS: <min>-<max> (<count> total)"
            m = re.search(r'\bCPUS:\s*\d+-\d+\s*\((\d+)\s+total\)', line)
            if m:
                cpus = int(m.group(1))

        if line.startswith("PANIC:"):
            panic_message = line.replace("PANIC:", "").strip()
        if line.startswith("UPTIME:"):
            panic_time = line.replace("UPTIME:", "").strip()
        if "RELEASE" in line:
            # e.g., "RELEASE: 4.18.0-553.66.1.el8_10.x86_64"
            parts = line.split()
            if parts:
                kernel_version = parts[-1]

    # Sensible fallbacks
    if hz is None:
        hz = 1000
    if cpus is None:
        m = re.search(r'CPUS:\s*(\d+)', out)
        cpus = int(m.group(1)) if m else 0

    return out, hz, cpus, panic_time, panic_message, kernel_version


def detect_rhel_version(kernel_version: str) -> int:
    """Rough map of kernel major to RHEL generation."""
    # RHEL7 ~ 3.10, RHEL8 ~ 4.18, RHEL9 ~ 5.14
    if kernel_version.startswith("3."):
        return 7
    elif kernel_version.startswith("4."):
        return 8
    elif kernel_version.startswith("5."):
        return 9
    else:
        return 9

# ---------------------------------------------------------------------------
# Jiffies helpers
# ---------------------------------------------------------------------------

def jiffies_mask(bits=MAX_JIFFIES_BITS):
    return (1 << bits) - 1


def jiffies_diff(now, then, bits=MAX_JIFFIES_BITS):
    """Return unsigned jiffies delta handling wraparound like time_after()."""
    if now is None or then is None:
        return None
    mask = jiffies_mask(bits)
    return (now - then) & mask


def get_current_jiffies():
    try:
        return int(readSymbol("jiffies")) & jiffies_mask()
    except Exception:
        cprint(C.yellow, "WARNING: Could not read jiffies.")
        return None


def as_u64(value):
    """Coerce a pykdump field to an unsigned 64-bit integer."""
    if value is None:
        return None
    return int(value) & ULONG_MAX


def read_symbol_int(name):
    try:
        return int(readSymbol(name))
    except Exception:
        return None


def as_addr(value):
    """Address of a pykdump pointer field, or 0 if NULL/unreadable."""
    if value is None:
        return 0
    try:
        return int(Addr(value)) & ULONG_MAX
    except Exception:
        try:
            return int(value) & ULONG_MAX
        except Exception:
            return 0


def fmt_jiffies(delta, hz):
    if delta is None:
        return "n/a"
    if not hz:
        return f"{delta} jiffies"
    return f"{delta} jiffies (~{delta / float(hz):.3f}s)"


def classify_jiffies_stall(jiffies_stall):
    """
    Tell a real stall-check deadline from rcu_cpu_stall_reset() sentinels.

    RHEL 9+ writes ULONG_MAX.  RHEL 7/8 writes jiffies + ULONG_MAX/2, which
    sets bit 63 and leaves the original jiffies recoverable.
    Returns ("reset", embedded_jiffies_or_None) or ("armed", deadline).
    """
    js = as_u64(jiffies_stall)
    if js is None:
        return "unknown", None
    if js == ULONG_MAX:
        return "reset", None
    if js >= (1 << 63):
        embedded = js - STALL_RESET_BIAS
        # A live jiffies value sits far below 2^62.  Anything larger is not
        # the RHEL 7/8 sentinel.
        if 0 < embedded < (1 << 62):
            return "reset", embedded
    return "armed", js


def gp_seq_counter(gp_seq, rhel_version):
    """Sequence counter.  On 4.18+ the low 2 bits are the GP state."""
    if rhel_version == 7:
        return gp_seq
    return gp_seq >> 2


def _opt_int(obj, name):
    try:
        raw = getattr(obj, name)
    except Exception:
        return None
    try:
        return int(raw)
    except Exception:
        return None


def _opt_bool(obj, name):
    try:
        raw = getattr(obj, name)
    except Exception:
        return None
    try:
        return bool(raw)
    except Exception:
        return None


def _yn(value):
    if value is None:
        return "-"
    return "yes" if value else "no"


def _stall_why(behind, urgent, heavy):
    """Why a qsmask CPU has not reported a quiescent state."""
    parts = []
    if behind > 0:
        parts.append(f"gp_seq {behind} GP behind")
    elif behind < 0:
        parts.append(f"gp_seq {-behind} GP ahead")
    if urgent is None and heavy is None:
        parts.append("bit set in leaf qsmask")
    elif urgent and heavy:
        parts.append("no sched tick since FQS; heavy QS requested")
    elif urgent:
        parts.append("no sched tick since FQS")
    elif heavy:
        parts.append("sched tick ran; QS still missing")
    else:
        parts.append("in qsmask; FQS has not escalated")
    return "; ".join(parts)

# ---------------------------------------------------------------------------
# Symbol lookup
# ---------------------------------------------------------------------------

def get_symbol_addr(symbol):
    """
    Resolve a kernel symbol to its address via 'crash> sym <symbol>'.

    FIX: The previous heuristic (checking for '0x'/'ffff' prefix on tokens[0]
    and then blindly falling through to tokens[0] anyway) could silently return
    a garbage value when neither branch matched.  Now we scan all tokens for
    the first one that looks like a kernel virtual address and raise explicitly
    if none is found.
    """
    try:
        output = exec_crash_command(f"sym {symbol}")
        tokens = output.split()
        for tok in tokens:
            # Accept hex strings that look like kernel addresses (with or without 0x prefix)
            clean = tok.rstrip(":")
            try:
                val = int(clean, 16)
                # Kernel virtual addresses on x86_64 are in the upper half
                if val > 0x1000:
                    return val
            except ValueError:
                continue
        cprint(C.yellow, f"WARNING: get_symbol_addr({symbol}): no valid address token in: {output!r}")
        return None
    except Exception as e:
        cprint(C.yellow, f"WARNING: get_symbol_addr({symbol}) failed: {e}")
        return None

# ---------------------------------------------------------------------------
# GP sequence helpers
# ---------------------------------------------------------------------------

def decode_gp_seq_v4(gp_seq: int):
    """On 4.18+ low 2 bits are state, upper bits are sequence."""
    state_bits = gp_seq & 0x3
    seq = gp_seq >> 2
    return seq, state_bits

# ---------------------------------------------------------------------------
# Global RCU state
# ---------------------------------------------------------------------------

def get_rcu_state(rhel_version, hz=None, verbose=False, debug=False):
    # Symbol names differ for RHEL7 vs 8/9
    rcu_state_symbol = "rcu_sched_state" if rhel_version == 7 else "rcu_state"
    rcu_state_addr = get_symbol_addr(rcu_state_symbol)
    if not rcu_state_addr:
        cprint(C.red, f"ERROR: {rcu_state_symbol} symbol not found.")
        return None

    try:
        rcu_state = readSU("struct rcu_state", rcu_state_addr)
        if debug:
            cprint(C.cyan, f"[Debug] {rcu_state_symbol} @ 0x{rcu_state_addr:x}")

        if rhel_version == 7:
            # 3.10 uses completed/gpnum integers; gp_start and jiffies_stall may
            # be absent on older point releases (added in backports).
            # FIX: cast via int() so we get 0 rather than a raw pykdump proxy
            # when the field exists but the backport is absent.
            completed = int(getattr(rcu_state, "completed"))
            gpnum     = int(getattr(rcu_state, "gpnum"))
            gp_in_progress = (completed != gpnum)

            raw_gp_start     = getattr(rcu_state, "gp_start",     None)
            raw_jiffies_stall = getattr(rcu_state, "jiffies_stall", None)
            # FIX: safely coerce to int; fall back to 0 only after attempting
            # the cast so a proxy object does not silently become truthy.
            gp_start      = as_u64(raw_gp_start) if raw_gp_start is not None else 0
            jiffies_stall = as_u64(raw_jiffies_stall) if raw_jiffies_stall is not None else 0

            gp_seq       = as_u64(gpnum)
            state_bits   = 1 if gp_in_progress else 0
            disp_gp_seq  = gp_seq
            completed_val = completed
        else:
            gp_seq        = as_u64(getattr(rcu_state, "gp_seq"))
            gp_start      = as_u64(getattr(rcu_state, "gp_start"))
            jiffies_stall = as_u64(getattr(rcu_state, "jiffies_stall"))
            state_bits    = gp_seq & 0x3
            gp_in_progress = (state_bits != 0)
            disp_gp_seq, _ = decode_gp_seq_v4(gp_seq)

        if hz is None:
            _sys_out, hz, *_rest = parse_sys()
        jiffies_now = get_current_jiffies()
        gp_age = jiffies_diff(jiffies_now, gp_start) if (jiffies_now is not None and gp_start) else None

        stall_timeout_s = read_symbol_int("rcu_cpu_stall_timeout")
        if stall_timeout_s is None:
            stall_timeout_s = DEFAULT_STALL_TIMEOUT_SEC
        # Same clamp as rcu_jiffies_till_stall_check().
        stall_timeout_s_eff = min(300, max(3, int(stall_timeout_s)))
        stall_timeout_j = stall_timeout_s_eff * int(hz)
        stall_suppress = read_symbol_int("rcu_cpu_stall_suppress")
        stall_mode, stall_at = classify_jiffies_stall(jiffies_stall)

        gp_state = _opt_int(rcu_state, "gp_state")
        gp_activity = as_u64(_opt_int(rcu_state, "gp_activity"))
        gp_kthread_age = (jiffies_diff(jiffies_now, gp_activity)
                          if (jiffies_now is not None and gp_activity) else None)
        n_force_qs = as_u64(_opt_int(rcu_state, "n_force_qs"))
        n_force_qs_gpstart = as_u64(_opt_int(rcu_state, "n_force_qs_gpstart"))
        fqs_this_gp = None
        if (n_force_qs is not None and n_force_qs_gpstart is not None
                and n_force_qs >= n_force_qs_gpstart):
            fqs_this_gp = n_force_qs - n_force_qs_gpstart
        nr_fqs_stall = _opt_int(rcu_state, "nr_fqs_jiffies_stall")

        cprint(C.bold, "\n=== Global RCU State ===")
        if rhel_version == 7:
            print(f"Current GP Number    : {disp_gp_seq} "
                  f"(completed={completed_val}, in_progress={bool(state_bits)})")
        else:
            print(f"Current GP Seq Number: {disp_gp_seq} "
                  f"(raw=0x{gp_seq:x}, state_bits={state_bits})")

        print(f"GP Start (jiffies)   : {gp_start}")
        if gp_age is not None:
            print(f"GP Age               : {fmt_jiffies(gp_age, hz)}")
        timeout_note = ""
        if stall_timeout_s != stall_timeout_s_eff:
            timeout_note = f", raw rcu_cpu_stall_timeout={stall_timeout_s}"
        print(f"Stall timeout        : {stall_timeout_s_eff}s "
              f"({stall_timeout_j} jiffies{timeout_note})")

        if stall_mode == "reset":
            if stall_at is not None and gp_start:
                into_gp = jiffies_diff(stall_at, gp_start)
                cprint(C.yellow,
                       "Stall check          : suppressed by rcu_cpu_stall_reset() "
                       f"at jiffies {stall_at} ({fmt_jiffies(into_gp, hz)} into this GP)")
            else:
                cprint(C.yellow,
                       "Stall check          : suppressed by rcu_cpu_stall_reset() "
                       "(jiffies_stall = ULONG_MAX)")
            if nr_fqs_stall:
                print(f"                       stall check resumes after "
                      f"{nr_fqs_stall} more FQS loop(s)")
        elif stall_mode == "armed" and jiffies_now is not None and stall_at:
            until = jiffies_diff(stall_at, jiffies_now)
            # time_after(now, deadline) == unsigned (now - deadline) < 2^(bits-1)
            passed = jiffies_diff(jiffies_now, stall_at) < (1 << (MAX_JIFFIES_BITS - 1))
            if passed:
                ago = jiffies_diff(jiffies_now, stall_at)
                cprint(C.yellow,
                       "Stall check          : armed, deadline passed "
                       f"({fmt_jiffies(ago, hz)} ago, jiffies_stall={stall_at})")
            else:
                print(f"Stall check          : armed, next check in {fmt_jiffies(until, hz)} "
                      f"(jiffies_stall={stall_at})")
        else:
            print(f"Stall check          : jiffies_stall={jiffies_stall}")

        if stall_suppress:
            cprint(C.yellow,
                   f"Stall warnings       : suppressed (rcu_cpu_stall_suppress={stall_suppress})")
        if gp_state is not None:
            state_name = GP_STATE_NAMES[gp_state] if 0 <= gp_state < len(GP_STATE_NAMES) else str(gp_state)
            kthread_txt = f"GP kthread           : {state_name}"
            if gp_kthread_age is not None:
                kthread_txt += f", last activity {fmt_jiffies(gp_kthread_age, hz)} ago"
            if gp_kthread_age is not None and gp_kthread_age > 2 * int(hz):
                cprint(C.yellow, kthread_txt + "  [GP kthread starved]")
            else:
                print(kthread_txt)
        if fqs_this_gp is not None:
            print(f"FQS scans this GP    : {fqs_this_gp}")

        if gp_in_progress:
            cprint(C.yellow, "[IN PROGRESS] RCU grace period is currently in progress.")
        else:
            cprint(C.green,  "[IDLE]        No active RCU grace period detected.")

        if verbose:
            print(f"\n[Verbose] jiffies_stall raw={jiffies_stall}")
            print(f"[Verbose] Raw RCU State:\n{rcu_state}")

        return {
            "rcu_state"        : rcu_state,
            "gp_seq"           : gp_seq,
            "gp_start"         : gp_start,
            "jiffies_stall"    : jiffies_stall,
            "gp_in_progress"   : gp_in_progress,
            "state_bits"       : state_bits,
            "hz"               : int(hz),
            "jiffies_now"      : jiffies_now,
            "gp_age"           : gp_age,
            "stall_timeout_j"  : stall_timeout_j,
            "stall_timeout_s"  : stall_timeout_s_eff,
            "stall_mode"       : stall_mode,
            "stall_suppress"   : stall_suppress,
            "gp_kthread_age"   : gp_kthread_age,
            "fqs_this_gp"      : fqs_this_gp,
        }
    except Exception as e:
        cprint(C.red, f"ERROR: Failed to read RCU state: {e}")
        return None

# ---------------------------------------------------------------------------
# Per-CPU RCU data
# ---------------------------------------------------------------------------

def _read_cpu_rcu(cpu, rhel_version, rcu_ctx, node_cache):
    """
    Read one CPU's RCU state.

    A CPU is blocking the current grace period when its bit is set in the
    leaf rcu_node qsmask.  core_needs_qs / qs_pending is the CPU-local copy
    and stays stale on CPUs that have not run note_gp_changes().
    """
    if rhel_version == 7:
        addr = percpu.get_cpu_var("rcu_sched_data")[cpu]
        rcu_data = readSU("struct rcu_data", addr)
        gp_value = as_u64(getattr(rcu_data, "gpnum"))
        needs_qs = bool(getattr(rcu_data, "qs_pending"))
    else:
        addr = percpu.get_cpu_var("rcu_data")[cpu]
        rcu_data = readSU("struct rcu_data", addr)
        gp_value = as_u64(getattr(rcu_data, "gp_seq"))
        needs_qs = bool(getattr(rcu_data, "core_needs_qs"))

    global_ctr = gp_seq_counter(rcu_ctx["gp_seq"], rhel_version)
    cpu_ctr = gp_seq_counter(gp_value, rhel_version)
    behind = global_ctr - cpu_ctr

    grpmask = as_u64(_opt_int(rcu_data, "grpmask"))
    in_qsmask = None
    grplo = grphi = None
    gp_tasks = 0
    node_addr = as_addr(getattr(rcu_data, "mynode", None))
    if node_addr and grpmask:
        if node_addr not in node_cache:
            node_cache[node_addr] = readSU("struct rcu_node", node_addr)
        node = node_cache[node_addr]
        qsmask = as_u64(_opt_int(node, "qsmask"))
        if qsmask is not None:
            in_qsmask = bool(qsmask & grpmask)
        grplo = _opt_int(node, "grplo")
        grphi = _opt_int(node, "grphi")
        try:
            gp_tasks = as_addr(getattr(node, "gp_tasks", None))
        except Exception:
            gp_tasks = 0

    urgent = _opt_bool(rcu_data, "rcu_urgent_qs")
    heavy = _opt_bool(rcu_data, "rcu_need_heavy_qs")
    ticks = _opt_int(rcu_data, "ticks_this_gp")

    # qsmask is authoritative.  If the leaf could not be read, a CPU whose
    # gp_seq matches the current GP and still has needs_qs is the fallback.
    if in_qsmask is None:
        blocking = bool(needs_qs and behind == 0)
        qsmask_known = False
    else:
        blocking = bool(in_qsmask)
        qsmask_known = True

    return {
        "cpu": cpu,
        "addr": addr,
        "gp_ctr": cpu_ctr,
        "behind": behind,
        "needs_qs": needs_qs,
        "in_qsmask": in_qsmask,
        "qsmask_known": qsmask_known,
        "blocking": blocking,
        "urgent": urgent,
        "heavy": heavy,
        "ticks": ticks,
        "grplo": grplo,
        "grphi": grphi,
        "gp_tasks": gp_tasks,
    }


def _cpu_row(rec, stalled):
    ticks = "-" if rec["ticks"] is None else str(rec["ticks"])
    if rec["blocking"]:
        why = _stall_why(rec["behind"], rec["urgent"], rec["heavy"])
        if not rec["qsmask_known"]:
            why = "qsmask unread; " + why
        note = ("STALL: " + why) if stalled else why
    elif rec["needs_qs"]:
        note = "stale needs_qs"
    else:
        note = ""
    return (f"{rec['cpu']:<5} {rec['gp_ctr']:<12} {rec['behind']:<8} "
            f"{_yn(rec['in_qsmask']):<8} {_yn(rec['needs_qs']):<10} "
            f"{_yn(rec['urgent']):<8} {_yn(rec['heavy']):<8} {ticks:<8} {note}")


def get_per_cpu_rcu_data(rcu_ctx, rhel_version, hz, verbose=False, debug=False,
                         qs_warn_jiffies=None, cpu_filter=None, do_stall_check=True,
                         show_all=False):
    _sys_out, sys_hz, cpu_count_val, *_ = parse_sys()
    if hz is None:
        hz = sys_hz
    empty = {"any_qs_pending": False, "qs_pending_cpus": set(),
             "blocking_cpus": set(), "stall_cpus": set(),
             "stale_cpus": set(), "cpu_count": 0}
    if cpu_count_val == 0:
        cprint(C.red, "ERROR: No CPUs detected, cannot proceed with per-CPU data.")
        return empty

    gp_in_progress = rcu_ctx["gp_in_progress"]
    gp_age = rcu_ctx.get("gp_age")
    if gp_age is None:
        jiffies_now = rcu_ctx.get("jiffies_now")
        if jiffies_now is None:
            jiffies_now = get_current_jiffies()
        gp_start = rcu_ctx.get("gp_start")
        gp_age = jiffies_diff(jiffies_now, gp_start) if (jiffies_now is not None and gp_start) else None

    threshold = qs_warn_jiffies if qs_warn_jiffies is not None else rcu_ctx.get("stall_timeout_j")
    if not threshold:
        threshold = DEFAULT_STALL_TIMEOUT_SEC * int(hz)
    past_timeout = bool(gp_in_progress and gp_age is not None and gp_age >= threshold)

    records = []
    node_cache = {}
    for cpu in range(cpu_count_val):
        if cpu_filter is not None and cpu not in cpu_filter:
            continue
        try:
            rec = _read_cpu_rcu(cpu, rhel_version, rcu_ctx, node_cache)
            records.append(rec)
            if debug:
                cprint(C.cyan, f"   [Debug] rcu_data[{cpu}] @ {rec['addr']:#x} "
                               f"qsmask={rec['in_qsmask']} behind={rec['behind']}")
        except Exception as e:
            print(cfmt(C.red, f"{cpu:<5} FAILED to read RCU data: {e}"))

    blocking = [r for r in records if r["blocking"]]
    stall = blocking if (past_timeout and do_stall_check) else []
    stall_ids = {r["cpu"] for r in stall}
    stale = [r for r in records if r["needs_qs"] and not r["blocking"]]
    qs_pending_cpus = {r["cpu"] for r in records if r["needs_qs"]}
    blocked_leaves = []
    seen_leaves = set()
    for r in blocking:
        if r["gp_tasks"] and r["grplo"] is not None:
            key = (r["grplo"], r["grphi"])
            if key not in seen_leaves:
                seen_leaves.add(key)
                blocked_leaves.append(key)

    cprint(C.bold, "\n=== Stall CPUs ===")
    if not do_stall_check:
        print("Stall assessment skipped (--no-stall-check).")
    elif not gp_in_progress:
        cprint(C.green, "[IDLE] No grace period in progress. No stall CPUs.")
    elif not blocking:
        if gp_age is not None and gp_age >= threshold:
            cprint(C.yellow,
                   "[NONE] GP age is past the stall timeout, but no CPU is in "
                   "leaf qsmask. Look at the GP kthread above.")
        else:
            cprint(C.green,
                   "[OK] No CPU is in leaf qsmask. No CPU is blocking this grace period.")
    elif past_timeout:
        cprint(C.red,
               f"[STALL] {len(stall)} CPU(s) still in leaf qsmask after "
               f"{fmt_jiffies(gp_age, hz)} (timeout {fmt_jiffies(threshold, hz)}): "
               f"{_format_cpu_list(stall_ids)}")
        if rcu_ctx.get("stall_mode") == "reset" or rcu_ctx.get("stall_suppress"):
            cprint(C.yellow,
                   "Kernel stall warnings are disarmed, so dmesg may not contain "
                   "an RCU stall message. qsmask is the current holdout list.")
    else:
        cprint(C.yellow,
               f"[HOLDING] {len(blocking)} CPU(s) are in leaf qsmask, but GP age "
               f"{fmt_jiffies(gp_age, hz)} is under the stall timeout "
               f"{fmt_jiffies(threshold, hz)}: "
               f"{_format_cpu_list(r['cpu'] for r in blocking)}")

    show = records if show_all else blocking
    if show:
        print("QSmask is this CPU's bit in the leaf rcu_node. "
              "urgent/heavy are rcu_urgent_qs / rcu_need_heavy_qs.")
        hdr = (f"{'CPU':<5} {'GP-Seq':<12} {'Behind':<8} {'QSmask':<8} "
               f"{'needs_qs':<10} {'urgent':<8} {'heavy':<8} {'ticks':<8} note")
        print(cfmt(C.cyan, hdr))
        ordered = sorted(show, key=lambda r: (not r["blocking"], r["cpu"]))
        for rec in ordered:
            row = _cpu_row(rec, rec["cpu"] in stall_ids)
            if rec["cpu"] in stall_ids:
                print(cfmt(C.red, row))
            elif rec["blocking"] or (rec["needs_qs"] and not rec["blocking"]):
                print(cfmt(C.yellow, row))
            else:
                print(row)

    if blocked_leaves:
        for lo, hi in blocked_leaves:
            cprint(C.yellow,
                   f"Preempted RCU readers are blocking the GP on leaf CPUs {lo}-{hi} "
                   f"(rcu_node.gp_tasks).")

    if stale:
        cprint(C.yellow,
               "Stale needs_qs, not in qsmask (not holding this GP): "
               f"{_format_cpu_list(r['cpu'] for r in stale)}")
    if cpu_filter is not None:
        print(f"CPU filter               : {_format_cpu_list(cpu_filter)}")
    quiet = len(records) - len(blocking)
    if quiet and not show_all:
        print(f"{quiet} CPU(s) are not in qsmask.")

    return {"any_qs_pending": bool(qs_pending_cpus),
            "qs_pending_cpus": qs_pending_cpus,
            "blocking_cpus": {r["cpu"] for r in blocking},
            "stall_cpus": stall_ids,
            "stale_cpus": {r["cpu"] for r in stale},
            "cpu_count": cpu_count_val}

# ---------------------------------------------------------------------------
# CPU list formatter
# ---------------------------------------------------------------------------

def _format_cpu_list(cpus):
    """Format a sorted iterable of CPU IDs into compact ranges: [0-3,5,7-9]."""
    if not cpus:
        return "[]"
    s = sorted(cpus)
    ranges = []
    start = prev = s[0]
    for x in s[1:]:
        if x == prev + 1:
            prev = x
        else:
            ranges.append((start, prev))
            start = prev = x
    ranges.append((start, prev))
    parts = [f"{a}" if a == b else f"{a}-{b}" for a, b in ranges]
    return "[" + ",".join(parts) + "]"

# ---------------------------------------------------------------------------
# Log stall parser
# ---------------------------------------------------------------------------

def _is_stall_header(line):
    return ("self-detected stall on CPU" in line or
            "detected stalls on CPUs/tasks" in line)


def last_rcu_stall_summary():
    """
    Parse 'crash> log' for the most recent RCU CPU stall block.
    CPU ids come from the kernel's '<cpu>-OoNn:' lines, not from every number
    in the block.  Returns dict or None.
    """
    try:
        out = exec_crash_command("log")
    except Exception:
        return None

    lines = out.splitlines()
    start_idxs = [i for i, l in enumerate(lines) if _is_stall_header(l)]
    if not start_idxs:
        return None

    i   = start_idxs[-1]
    end = len(lines)
    for j in range(i + 1, min(i + 400, len(lines))):
        if _is_stall_header(lines[j]) or "Task dump for CPU" in lines[j]:
            end = j
            break
    block = lines[i:end]

    cpu_set = set()
    t_val = g_val = c_val = None
    for l in block:
        m = re.match(r'\s*(\d+)-', l)
        if m:
            cpu_set.add(int(m.group(1)))
        m = re.search(r't=(\d+)\s*jiffies.*?g=(-?\d+)', l)
        if m:
            t_val = int(m.group(1))
            g_val = int(m.group(2))
            c = re.search(r'\s[cq]=(-?\d+)', l)
            if c:
                c_val = int(c.group(1))

    return {"t_jiffies": t_val, "g": g_val, "c": c_val,
            "cpus": cpu_set, "raw_lines": block}

# ---------------------------------------------------------------------------
# Verbose info / reference
# ---------------------------------------------------------------------------

def show_info():
    cprint(C.bold, """
RCU Terminology Reference
=========================

Grace Period (GP):
    A grace period is a timeframe during which all CPUs must pass through
    a quiescent state.  RCU defers freeing or modifying data until the GP
    ends to ensure all pre-existing readers are done.

Quiescent State (QS):
    A state in which a CPU is guaranteed to have exited any RCU read-side
    critical sections that began before this point.
    Typical quiescent states:
        - Returning to user space
        - Going idle
        - Context switches (for kernel RCU)

RCU Progress:
    A new grace period starts  ->  CPUs are marked as needing a QS
    Once all CPUs report QS    ->  GP completes  ->  deferred actions proceed

Why it Matters:
    If a CPU does not report QS, the GP stalls.
    This can cause hangs, memory leaks, or delayed cleanup.

Visual Workflow
===============

                  [RCU Subsystem Starts GP]
                            |
                            v
          +-------------------------------------------+
          | Mark all CPUs as needing Quiescence State |
          +-------------------------------------------+
                            |
                            v
   +-------------------+   +-------------------+   +-------------------+
   | CPU 0 in kernel   |   | CPU 1 to userspace|   | CPU 2 idle        |
   | -> no QS yet      |   | -> reports QS [Y] |   | -> reports QS [Y] |
   +-------------------+   +-------------------+   +-------------------+
                            |
   <=== Waiting for all CPUs to report QS ===>
                            |
                            v
                +-----------------------------+
                | All CPUs reached QS [Y]     |
                | Grace Period Completed [Y]  |
                +-----------------------------+
                            |
                            v
               [Deferred callbacks executed]
""")

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="RCU state checker for crash VMcore analysis.")
    parser.add_argument("-v", "--verbose",
                        action="store_true", help="Enable verbose output")
    parser.add_argument("-d", "--debug",
                        action="store_true",
                        help="Show debug info (struct addresses, symbols)")
    parser.add_argument("--qs-warn", type=int, default=None,
                        help=("Override stall-age threshold in jiffies "
                              "(default: rcu_cpu_stall_timeout * HZ)"))
    parser.add_argument("--cpu", type=str,
                        help="Comma/range list to limit CPUs (e.g. '0,2,5-8')")
    parser.add_argument("--all-cpus",
                        action="store_true",
                        help="Print every CPU, not only CPUs in leaf qsmask")
    parser.add_argument("--no-stall-check",
                        action="store_true", help="Skip final stall assessment")
    args = parser.parse_args()

    _sys_out, hz, cpus, _panic_time, _panic_message, kernel_version = parse_sys()
    rhel_version = detect_rhel_version(kernel_version)

    # Summarize last RCU stall from the kernel log, if present
    stall = last_rcu_stall_summary()
    if stall:
        cpus_in_log = sorted([x for x in stall["cpus"]
                               if isinstance(x, int) and 0 <= x < max(cpus, 1)])
        t_j = stall.get("t_jiffies")
        g   = stall.get("g")
        c   = stall.get("c")
        t_sec = (t_j / float(hz)) if (t_j is not None and hz) else None
        cprint(C.bold, "\n=== Last RCU Stall (from log) ===")
        if t_j is not None:
            cprint(C.red, f"Duration at report: {t_j} jiffies (~{t_sec:.3f}s @ HZ={hz})")
        if g is not None and c is not None:
            print(f"GP numbers: g={g}  c={c}  (in_progress={g != c})")
        print(f"CPUs listed: {_format_cpu_list(cpus_in_log)}")

    rcu_ctx = get_rcu_state(rhel_version, hz, args.verbose, args.debug)
    if rcu_ctx:
        cpu_filter = None
        if args.cpu:
            s   = args.cpu.replace(" ", "")
            sel = set()
            for part in s.split(","):
                if "-" in part:
                    a, b = part.split("-", 1)
                    sel.update(range(int(a), int(b) + 1))
                elif part:
                    sel.add(int(part))
            cpu_filter = sorted(sel)

        per_cpu = get_per_cpu_rcu_data(
            rcu_ctx, rhel_version, hz,
            args.verbose, args.debug,
            qs_warn_jiffies=args.qs_warn,
            cpu_filter=cpu_filter,
            do_stall_check=not args.no_stall_check,
            show_all=args.all_cpus,
        )

        if stall and isinstance(per_cpu, dict):
            blocking = per_cpu.get("blocking_cpus", set())
            stalling = per_cpu.get("stall_cpus", set())
            overlap = sorted(set(blocking).intersection(stall["cpus"]))
            cprint(C.bold, "\n=== Correlation ===")
            print(f"CPUs in qsmask now          : {_format_cpu_list(blocking)}")
            print(f"Of which past stall timeout : {_format_cpu_list(stalling)}")
            print(cfmt(C.magenta,
                       f"Overlap with last log stall : {_format_cpu_list(overlap)}"))

    if args.verbose:
        show_info()


if __name__ == "__main__":
    main()
