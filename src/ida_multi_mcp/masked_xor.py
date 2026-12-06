"""Optional Hex-Rays simplification of masked word updates to stack locals."""

import ida_hexrays as h
import ida_netnode

_NODE = "$ ida-multi-mcp masked xor"
_hook = None


def enabled():
    return ida_netnode.netnode(_NODE, 0, False).altval(0) == 1


def _nested(op, opcode):
    if op.t == h.mop_d and op.d.opcode == opcode:
        return op.d
    return None


def _fold(ins):
    # (((value ^ old) & mask) ^ old) & mask == value & mask.
    # Only discard identical stack reads. Keep the source load exactly once.
    if ins.opcode != h.m_and or ins.d.t != h.mop_S or ins.d.size != 2:
        return False
    if ins.r.t != h.mop_n or ins.r.size != 2:
        return False
    outer = _nested(ins.l, h.m_xor)
    if outer is None:
        return False
    prior, update = (outer.l, outer.r) if outer.l.t == h.mop_S else (outer.r, outer.l)
    if not prior.equal_mops(ins.d, 0) or prior.has_side_effects():
        return False
    masked = _nested(update, h.m_and)
    if masked is None or not masked.r.equal_mops(ins.r, 0):
        return False
    inner = _nested(masked.l, h.m_xor)
    if inner is None:
        return False
    for old, value in ((inner.l, inner.r), (inner.r, inner.l)):
        if not old.equal_mops(prior, 0) or value.size != 2:
            continue
        if value.has_side_effects() or old.has_side_effects():
            continue
        # Copy before replacing the operand that owns the nested instructions.
        ins.l.assign(h.mop_t(value))
        return True
    return False


class _MaskedXor(h.Hexrays_Hooks):
    def glbopt(self, mba):
        if not enabled():
            return 0
        changed = False
        for i in range(mba.qty):
            block = mba.get_mblock(i)
            ins = block.head
            while ins:
                if _fold(ins):
                    block.mark_lists_dirty()
                    changed = True
                ins = ins.next
        if changed:
            mba.mark_chains_dirty()
            return h.MERR_LOOP
        return 0


def install():
    global _hook
    if _hook is None:
        hook = _MaskedXor()
        if not h.init_hexrays_plugin() or not hook.hook():
            raise RuntimeError("Could not install the masked XOR simplification")
        _hook = hook


def uninstall():
    global _hook
    if _hook is not None:
        _hook.unhook()
        _hook = None


def configure(value):
    if value:
        install()
    node = ida_netnode.netnode(_NODE, 0, True)
    node.altset(0, value)
    if enabled() != bool(value):
        raise RuntimeError("Could not save the masked XOR setting")
    if not value:
        uninstall()
    h.clear_cached_cfuncs()
