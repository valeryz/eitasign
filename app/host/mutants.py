"""mutants.py — does the test suite actually reject a broken proof verifier?

Each entry disables one check in wit_mpt.c and reruns the tests. A mutation
that SURVIVES is a check nothing tests, which for a Merkle verifier means a
forgery nothing would catch. Run via `make mutants`.

History worth keeping: the first version of the proof tests killed 4 of these
12. They caught every value mismatch and not one structural check — the
profile of a verifier that works on honest input and accepts forgeries. "The
tests pass" was not evidence; this is.

A mutation may be declared `survives` with a reason, for a check that is
defensive rather than load-bearing. A NOMATCH is a failure too: it means the
mutation has gone stale against the code and is no longer testing anything.
"""
import shutil
import subprocess
import sys

BASE, TGT = 'build/base.c', 'wit_mpt.c'

# (name, old, new, expected_to_survive_because)
MUTS = [
    ("node hash check",
     "if (memcmp(h, expect, 32) != 0) return fail;",
     "if (0) return fail;", None),
    ("path divergence",
     "if (pn != nib(key, consumed + i)) {",
     "if (0) {", None),
    ("leaf/extension flag",
     "*is_leaf = (flags & 2) != 0;",
     "*is_leaf = 1;", None),
    ("account value",
     "if (val_len != want_len || memcmp(val, want, want_len) != 0) return WIT_E_ACCOUNT_PROOF;",
     "if (0) return WIT_E_ACCOUNT_PROOF;", None),
    ("slot value",
     "if (val_len != want_len || memcmp(val, want, want_len) != 0) return WIT_E_SLOT_PROOF;",
     "if (0) return WIT_E_SLOT_PROOF;", None),
    ("zero slot absence",
     "return (out == MPT_EXCLUDED) ? WIT_OK : WIT_E_SLOT_PROOF;",
     "return WIT_OK;", None),
    ("leaf must end key",
     "if (consumed != 64) return fail;        /* a leaf must end the key */",
     "if (0) return fail;", None),
    ("leftover nodes (leaf)",
     "if (idx != proof_count) return fail;\n                *outcome = MPT_INCLUDED;",
     "if (0) return fail;\n                *outcome = MPT_INCLUDED;", None),
    ("empty-root strictness",
     "if (proof_count != 0) return fail;",
     "if (0) return fail;", None),
    ("hp zero padding",
     "if (!odd && (it->p[0] & 0x0fu)) return WIT_E_SLOT_PROOF;",
     "if (0) return WIT_E_SLOT_PROOF;", None),
    ("absent must be zero",
     "if (a->nonce || a->balance.limb[0] || a->balance.limb[1] ||\n            a->balance.limb[2] || a->balance.limb[3]) return WIT_E_ACCOUNT_PROOF;",
     "if (0) return WIT_E_ACCOUNT_PROOF;", None),
    ("hash ref length",
     "            if (child->len != 32) return fail;",
     "            if (0) return fail;",
     "defensive: a walk that follows 32 bytes read from a shorter item then "
     "runs out of nodes or mismatches the next hash, so its removal is not "
     "observable — it stays to avoid the over-read"),
]


def main():
    bad = 0
    for name, old, new, survives_because in MUTS:
        shutil.copy(BASE, TGT)
        s = open(TGT).read()
        if old not in s:
            print(f'  {name:24s} NOMATCH — the mutation is stale, it tests nothing')
            bad += 1
            continue
        open(TGT, 'w').write(s.replace(old, new, 1))
        subprocess.run(['rm', '-f', 'build/test_witness'], check=False)
        r = subprocess.run(['make', 'test'], capture_output=True, text=True)
        killed = r.returncode != 0
        if killed and survives_because:
            print(f'  {name:24s} killed — and was expected to survive; drop the exemption')
            bad += 1
        elif killed:
            print(f'  {name:24s} killed')
        elif survives_because:
            print(f'  {name:24s} survives, by design ({survives_because})')
        else:
            print(f'  {name:24s} SURVIVED — nothing tests this check')
            bad += 1
    shutil.copy(BASE, TGT)
    subprocess.run(['rm', '-f', 'build/test_witness'], check=False)
    expected = sum(1 for m in MUTS if m[3] is None)
    print(f'\n{expected} load-bearing checks, {len(MUTS) - expected} exempt by design, '
          f'{bad} problem(s)')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
