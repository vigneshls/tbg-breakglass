"""TBG: post-quantum transparent break-glass for EMRs (reference implementation).

Section numbers refer to the manuscript (Section 4). Everything runs in one
process; network transport is out of scope, so measured latencies are
cryptographic and protocol-processing costs only.
"""
from __future__ import annotations

from threading import Lock
from cryptography.exceptions import InvalidTag, InvalidSignature
import struct
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from . import merkle, shamir
from .backend import Backend, aead_decrypt, aead_encrypt, hkdf, random_bytes, sha256


# ---------------------------------------------------------------- encoding
def enc(*fields: bytes) -> bytes:
    """Unambiguous length-prefixed encoding."""
    return b"".join(struct.pack(">I", len(f)) + f for f in fields)


def u64(x: int) -> bytes:
    return struct.pack(">Q", x)


# ---------------------------------------------------------------- envelopes
@dataclass
class Envelope:
    kem_ct: bytes
    nonce: bytes
    ct: bytes

    def size(self) -> int:
        return len(self.kem_ct) + len(self.nonce) + len(self.ct)


def wrap(be: Backend, ek: bytes, x: bytes, ctx: bytes) -> Envelope:
    kem_ct, ss = be.kem_encaps(ek)
    k = hkdf(ss, ctx)
    nonce = random_bytes(12)
    return Envelope(kem_ct, nonce, aead_encrypt(k, nonce, x, ctx))


def unwrap(be: Backend, dk: bytes, env: Envelope, ctx: bytes) -> bytes:
    ss = be.kem_decaps(dk, env.kem_ct)
    return aead_decrypt(hkdf(ss, ctx), env.nonce, env.ct, ctx)


# ---------------------------------------------------------------- records
@dataclass
class Record:
    rid: str
    nonce: bytes
    ciphertext: bytes
    routine: Dict[str, Envelope]
    emergency: Dict[int, Envelope]
    t: int
    n: int

    def overhead_bytes(self, plaintext_len: int) -> int:
        env = sum(e.size() for e in self.routine.values()) + sum(e.size() for e in self.emergency.values())
        return env + len(self.nonce) + (len(self.ciphertext) - plaintext_len)


def protect(be: Backend, plaintext: bytes, rid: str, users: Dict[str, bytes],
            agent_eks: Dict[int, bytes], t: int) -> Record:
    """Section 4.2."""
    n = len(agent_eks)
    key = random_bytes(32)
    nonce = random_bytes(12)
    rid_b = rid.encode()
    ct = aead_encrypt(key, nonce, plaintext, rid_b)
    routine = {u: wrap(be, ek, key, enc(b"routine", rid_b, u.encode())) for u, ek in users.items()}
    shares = shamir.split(key, t, n)
    idx = sorted(agent_eks)
    emergency = {}
    for (x, s), i in zip(shares, idx):
        emergency[i] = wrap(be, agent_eks[i], bytes([x]) + s, enc(b"bg", rid_b, u64(i)))
    return Record(rid, nonce, ct, routine, emergency, t, n)


def routine_access(be: Backend, rec: Record, user: str, dk: bytes) -> bytes:
    key = unwrap(be, dk, rec.routine[user], enc(b"routine", rec.rid.encode(), user.encode()))
    return aead_decrypt(key, rec.nonce, rec.ciphertext, rec.rid.encode())


# ---------------------------------------------------------------- log maintainer
@dataclass
class STH:
    size: int
    root: bytes
    sig: bytes

    def message(self) -> bytes:
        return enc(b"TBG-STH", u64(self.size), self.root)


class LogMaintainer:
    """Untrusted log maintainer M. `fork()` exists only for tamper experiments."""

    def __init__(self, be: Backend) -> None:
        self.be = be
        self.vk, self._sk = be.sig_keygen()
        self.log = merkle.MerkleLog()

    def append(self, leaf: bytes) -> Tuple[int, STH]:
        m = self.log.append(leaf)
        return m, self.sth()

    def append_unsigned(self, leaf: bytes) -> int:
        """Bulk prefill without signing a head per leaf."""
        return self.log.append(leaf)

    def sth(self, size: Optional[int] = None) -> STH:
        size = len(self.log) if size is None else size
        root = self.log.root(size)
        head = STH(size, root, b"")
        head.sig = self.be.sign(self._sk, head.message())
        return head

    def inclusion_proof(self, m: int, size: int) -> List[bytes]:
        return self.log.inclusion_proof(m, size)

    def consistency_proof(self, old: int, new: int) -> List[bytes]:
        return self.log.consistency_proof(old, new)

    def sign_head(self, size: int, root: bytes) -> STH:
        """Sign an arbitrary head (used to simulate equivocation)."""
        head = STH(size, root, b"")
        head.sig = self.be.sign(self._sk, head.message())
        return head


def verify_sth(be: Backend, vk_m: bytes, head: STH) -> bool:
    return be.verify(vk_m, head.message(), head.sig)


# ---------------------------------------------------------------- requests
@dataclass(frozen=True)
class Request:
    rid: str
    clinician: str
    reason: str
    ts_ms: int
    nonce: bytes
    ek_d: bytes

    def encode(self) -> bytes:
        return enc(b"TBG-REQ", self.rid.encode(), self.clinician.encode(), self.reason.encode(),
                   u64(self.ts_ms), self.nonce, self.ek_d)

    def leaf(self) -> bytes:
        return b"\x01" + self.encode()

    def digest(self) -> bytes:
        return sha256(self.encode())


class Reject(Exception):
    pass


# ---------------------------------------------------------------- trustee agent
def verify_sig(be, vk, message, signature):
    if not vk or not isinstance(signature,bytes) or not signature:
        return False
    try:
        return be.verify(vk,message,signature)
    except (ValueError,TypeError,InvalidSignature):
        return False

def clinician_message(req):
    return enc(b"TBG-clinician-v2",req.encode())

def decision(req,head,idx):
    return enc(b"TBG-officer-v2",req.digest(),head.message(),u64(idx))

def response(req,head,idx,officer_sig,f):
    return enc(b"TBG-response-v2",decision(req,head,idx),officer_sig,
               sha256(enc(f.kem_ct,f.nonce,f.ct)))

@dataclass(frozen=True)
class Policy:
    log_vk: bytes
    threshold: int
    # Independently provisioned ordered (agent public key, officer public key) pairs
    roster: tuple
    def __post_init__(self):
        keys=[key for pair in self.roster for key in pair]
        if (not 1<=self.threshold<=len(self.roster)<=255 or
            len(set(keys+[self.log_vk]))!=2*len(self.roster)+1 or not all(keys)):
            raise ValueError("Invalid trust roster")

class TrusteeAgent:
    """Automated trustee A_i (Section 4.3, steps 3-4)."""

    def __init__(self, be: Backend, idx: int, vk_m: bytes,
                 *, clinicians: Dict[str, bytes], officer_vk: bytes,
                 window_ms: int = 300_000) -> None:
        self.be = be
        self.idx = idx
        self.ek, self._dk = be.kem_keygen()
        self.vk, self._sk = be.sig_keygen()
        self.vk_m = vk_m
        self.last_size = 0
        self.last_root = merkle.EMPTY_ROOT
        self.seen: set = set()
        self.clinicians = dict(clinicians)
        self.officer_vk = officer_vk
        self._guard = Lock()
        self.window_ms = window_ms
        self.timing: Dict[str, float] = {}

    def release(self,*args,**kwargs):
        with self._guard:
            return self._release(*args,**kwargs)

    def _release(self, req: Request, m: int, head: STH, incl: List[bytes],
                cons: List[bytes], rec: Record, *, clinician_sig: bytes, officer_sig: bytes):
        t0 = time.perf_counter()
        if not verify_sth(self.be, self.vk_m, head):
            raise Reject("bad tree-head signature")
        t1 = time.perf_counter()
        if not merkle.verify_inclusion(m, head.size, merkle.leaf_hash(req.leaf()), incl, head.root):
            raise Reject("request not included in log")
        if head.size < self.last_size or not merkle.verify_consistency(
                self.last_size, head.size, self.last_root, head.root, cons):
            raise Reject("log not consistent with last-seen head")
        t2 = time.perf_counter()
        now_ms = int(time.time() * 1000)
        if abs(now_ms - req.ts_ms) > self.window_ms:
            raise Reject("stale request")
        if req.nonce in self.seen:
            raise Reject("replayed request")
        if self.idx not in rec.emergency or rec.rid != req.rid:
            raise Reject("no envelope for this agent/record")
        if not verify_sig(self.be,self.clinicians.get(req.clinician),clinician_message(req),clinician_sig):
            raise Reject("unknown or unauthenticated clinician")
        if not verify_sig(self.be,self.officer_vk,decision(req,head,self.idx),officer_sig):
            raise Reject("officer declined")
        t3 = time.perf_counter()
        share = unwrap(self.be, self._dk, rec.emergency[self.idx], enc(b"bg", rec.rid.encode(), u64(self.idx)))
        f_i = wrap(self.be, req.ek_d, share, enc(b"share", req.digest(), u64(self.idx)))
        t4 = time.perf_counter()
        a_i = self.be.sign(self._sk, response(req,head,self.idx,officer_sig,f_i))
        t5 = time.perf_counter()
        self.seen.add(req.nonce)
        self.last_size, self.last_root = head.size, head.root
        self.timing = {"agent_sth_verify": t1 - t0, "agent_proof_verify": t2 - t1,
                       "agent_policy": t3 - t2, "agent_share_rewrap": t4 - t3,
                       "agent_approval_sign": t5 - t4}
        return f_i, a_i

    # rotation (Section 4.5): hand share j to a successor key
    def rewrap_for(self, rec: Record, new_ek: bytes) -> Envelope:
        ctx = enc(b"bg", rec.rid.encode(), u64(self.idx))
        return wrap(self.be, new_ek, unwrap(self.be, self._dk, rec.emergency[self.idx], ctx), ctx)


# ---------------------------------------------------------------- workstation
def break_glass(be, rec, clinician, reason, log, agents, *, policy, sign_request, authorize):
    """Local reference client. Signers run outside the trustee trust boundary.
    authorize(i,req,head) returns an officer signature or None on refusal.
    rec.rid must be the locally expected immutable record version.
    """
    if rec.t!=policy.threshold or rec.n!=len(policy.roster):
        raise Reject("threshold mismatch")
    ek,dk=be.kem_keygen()
    req=Request(rec.rid,clinician,reason,int(time.time()*1000),random_bytes(16),ek)
    cs=sign_request(clinician_message(req))
    m,head=log.append(req.leaf())
    incl=log.inclusion_proof(m,head.size)
    if not verify_sth(be,policy.log_vk,head) or not merkle.verify_inclusion(
            m,head.size,merkle.leaf_hash(req.leaf()),incl,head.root):
        raise Reject("invalid request evidence")
    points={}
    approvals=[]
    for agent in agents:
        i=agent.idx
        if i in points or not 1<=i<=len(policy.roster):
            continue
        vk,ovk=policy.roster[i-1]
        osig=authorize(i,req,head)
        if not verify_sig(be,ovk,decision(req,head,i),osig):
            continue
        try:
            proof=log.consistency_proof(agent.last_size,head.size)
            f,sig=agent.release(req,m,head,incl,proof,rec,clinician_sig=cs,officer_sig=osig)
            if not verify_sig(be,vk,response(req,head,i,osig,f),sig):
                continue
            raw=unwrap(be,dk,f,enc(b"share",req.digest(),u64(i)))
            if len(raw)!=33 or raw[0]!=i:
                continue
        except (Reject,InvalidTag,ValueError):
            continue
        points[i]=raw[1:]
        approvals.append(enc(u64(i),osig,sha256(enc(f.kem_ct,f.nonce,f.ct)),sig))
        if len(points)==policy.threshold:
            break
    if len(points)<policy.threshold:
        raise Reject("insufficient authenticated shares")
    log.append(enc(b"TBG-evidence-v2",req.digest(),head.message(),head.sig,cs,*approvals))
    key=shamir.reconstruct(list(points.items()))
    return aead_decrypt(key,rec.nonce,rec.ciphertext,req.rid.encode())

def audit(be: Backend, log: LogMaintainer, held: List[STH]) -> Dict[str, bool]:
    """Recompute the root from the published leaves and check held heads."""
    recomputed = merkle.MerkleLog()
    for leaf in log.log.leaves:
        recomputed.append(leaf)
    ok_sig = all(verify_sth(be, log.vk, h) for h in held)
    ok_match = all(h.size <= len(recomputed) and recomputed.root(h.size) == h.root for h in held)
    return {"signatures_valid": ok_sig, "heads_match_published_leaves": ok_match}


def compare_heads(be,vk_m,a,b,proof=None):
    """Neither unavailable nor rejected evidence is proof of equivocation."""
    if any(not 0<=h.size<2**64 or len(h.root)!=32 or
           not verify_sig(be,vk_m,h.message(),h.sig) for h in (a,b)):
        return "invalid"
    if a.size==b.size:
        return "consistent" if a.root==b.root else "conflict"
    lo,hi=sorted((a,b),key=lambda h:h.size)
    if lo.size==0:
        return "consistent" if lo.root==merkle.EMPTY_ROOT else "invalid"
    if not isinstance(proof,list) or not proof or not all(
            isinstance(node,bytes) and len(node)==32 for node in proof):
        return "inconclusive"
    if merkle.verify_consistency(lo.size,hi.size,lo.root,hi.root,proof):
        return "consistent"
    return "inconclusive"

def equivocation_evidence(be,vk_m,a,b,proof=None):
    return compare_heads(be,vk_m,a,b,proof)=="conflict"
