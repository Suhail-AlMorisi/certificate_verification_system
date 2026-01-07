import streamlit as st
import hashlib
import hmac
import time
from threading import Lock


class Certificate:
    def __init__(self, student_name, degree, university, issue_date):
        self.student_name = student_name
        self.degree = degree
        self.university = university
        self.issue_date = issue_date


def hash_certificate(cert):
    # Normalize fields (trim and collapse spaces) then hash for integrity
    def _norm(s: str) -> str:
        return " ".join(s.split()).strip()

    text = (
        _norm(str(cert.student_name))
        + "|" + _norm(str(cert.degree))
        + "|" + _norm(str(cert.university))
        + "|" + _norm(str(cert.issue_date))
    )
    return hashlib.sha256(text.encode()).hexdigest()


def sign_certificate_hash(certificate_hash, issuer_secret):
    # HMAC-SHA256 signature proves the issuer authorized this certificate hash
    return hmac.new(issuer_secret.encode(), certificate_hash.encode(), hashlib.sha256).hexdigest()


class Block:
    def __init__(self, index, timestamp, certificate_hash, issuer_signature, previous_hash, current_hash):
        self.index = index
        self.timestamp = timestamp
        self.certificate_hash = certificate_hash
        self.issuer_signature = issuer_signature
        self.previous_hash = previous_hash
        self.current_hash = current_hash


class SimpleBlockchain:
    def __init__(self):
        self.chain = []
        self.create_genesis_block()

    def create_genesis_block(self):
        genesis_hash = "GENESIS"
        genesis_signature = "GENESIS_SIG"
        block = self.build_block(genesis_hash, genesis_signature, "0")
        self.chain.append(block)

    def build_block(self, certificate_hash, issuer_signature, previous_hash):
        index = len(self.chain)
        timestamp = str(time.time())
        content = str(index) + "|" + timestamp + "|" + certificate_hash + "|" + issuer_signature + "|" + previous_hash
        current_hash = hashlib.sha256(content.encode()).hexdigest()
        return Block(index, timestamp, certificate_hash, issuer_signature, previous_hash, current_hash)

    def add_certificate(self, cert, issuer_secret):
        certificate_hash = hash_certificate(cert)
        issuer_signature = sign_certificate_hash(certificate_hash, issuer_secret)
        previous_hash = self.chain[-1].current_hash
        new_block = self.build_block(certificate_hash, issuer_signature, previous_hash)
        self.chain.append(new_block)

    def check_chain(self):
        # Re-hash blocks to see if links and signatures are intact
        for i in range(1, len(self.chain)):
            prev = self.chain[i - 1]
            curr = self.chain[i]
            content = str(curr.index) + "|" + curr.timestamp + "|" + curr.certificate_hash + "|" + curr.issuer_signature + "|" + curr.previous_hash
            recalculated = hashlib.sha256(content.encode()).hexdigest()
            if curr.previous_hash != prev.current_hash or curr.current_hash != recalculated:
                return False
        return True


def verify_certificate(cert, chain, issuer_secret):
    target_hash = hash_certificate(cert)
    expected_signature = sign_certificate_hash(target_hash, issuer_secret)
    for block in chain.chain[1:]:  # skip genesis
        if block.certificate_hash == target_hash and block.issuer_signature == expected_signature:
            return True
    return False

ISSUER_SECRET = "super_secret_key"

# Share blockchain across all users of this Streamlit server
@st.cache_resource
def get_chain_resource():
    return {"lock": Lock(), "chain": SimpleBlockchain()}

_RES = get_chain_resource()
lock = _RES["lock"]
blockchain = _RES["chain"]


st.title("Certificate Issuer / Verifier")

tab_issue, tab_verify = st.tabs(["Issue certificate", "Verify certificate"])

with tab_issue:
    name = st.text_input("Student name")
    degree = st.text_input("Degree")
    uni = st.text_input("University")
    date_val = st.date_input("Issue date")
    if st.button("Issue"):
        date_str = date_val.isoformat() if hasattr(date_val, "isoformat") else str(date_val)
        if not all([name, degree, uni, date_str]):
            st.error("All fields are required to issue a certificate")
        else:
            cert = Certificate(name, degree, uni, date_str)
            # Guard mutation for concurrent requests
            with lock:
                blockchain.add_certificate(cert, ISSUER_SECRET)
            h = hash_certificate(cert)
            sig = sign_certificate_hash(h, ISSUER_SECRET)
            st.success("Stored on chain")
            st.code(f"Hash: {h}\nSignature: {sig}")
            st.json({"blocks": len(blockchain.chain)})

with st.expander("View current chain"):
    st.write({"blocks": len(blockchain.chain)})
    for block in blockchain.chain:
        st.write({
            "index": block.index,
            "time": block.timestamp,
            "certificate_hash": block.certificate_hash,
            "issuer_signature": block.issuer_signature,
            "previous_hash": block.previous_hash,
            "current_hash": block.current_hash,
        })

with tab_verify:
    name_v = st.text_input("Student name", key="v_name")
    degree_v = st.text_input("Degree", key="v_degree")
    uni_v = st.text_input("University", key="v_uni")
    date_val_v = st.date_input("Issue date", key="v_date")
    if st.button("Verify"):
        date_v_str = date_val_v.isoformat() if hasattr(date_val_v, "isoformat") else str(date_val_v)
        if not all([name_v, degree_v, uni_v, date_v_str]):
            st.error("All fields are required to verify a certificate")
        else:
            cert = Certificate(name_v, degree_v, uni_v, date_v_str)
            ok = verify_certificate(cert, blockchain, ISSUER_SECRET)
            if ok:
                st.success("Certificate is VALID")
            else:
                st.error("Certificate is TAMPERED or unauthorized")