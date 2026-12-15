"""
Decentralized E-Voting System (mini project)

Install : pip install cryptography
Run     : python evoting.py          (interactive menu)
          python evoting.py --demo   (automatic demonstration)

Every node keeps its own copy of the blockchain and verifies every vote.
The nodes are simulated inside one program.
"""
import hashlib
import json
import os
import sys
import time
from collections import Counter
from getpass import getpass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

CANDIDATES = ["Alice", "Bob", "Charlie"]
DIFFICULTY = 3  # leading zeros required in a block hash


def block_hash(block):
    data = {k: v for k, v in block.items() if k != "hash"}
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def vote_message(voter_id, candidate):
    return json.dumps([voter_id, candidate]).encode()


def verify_vote(vote, registry):
    """A vote is valid only if a registered voter signed it for a real candidate."""
    public_hex = registry.get(vote["voter_id"])
    if public_hex is None or vote["candidate"] not in CANDIDATES:
        return False
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        key.verify(bytes.fromhex(vote["signature"]),
                   vote_message(vote["voter_id"], vote["candidate"]))
        return True
    except (InvalidSignature, ValueError):
        return False


def new_block(index, votes, previous_hash, timestamp):
    """Create a block and solve its proof of work."""
    block = {"index": index, "time": timestamp, "votes": votes,
             "previous_hash": previous_hash, "nonce": 0}
    while not block_hash(block).startswith("0" * DIFFICULTY):
        block["nonce"] += 1
    block["hash"] = block_hash(block)
    return block


def is_valid_chain(chain, registry):
    if not chain or chain[0] != new_block(0, [], "0" * 64, 0):
        return False
    voted = set()
    for i in range(1, len(chain)):
        block = chain[i]
        if (block["index"] != i
                or block["previous_hash"] != chain[i - 1]["hash"]
                or block["hash"] != block_hash(block)
                or not block["hash"].startswith("0" * DIFFICULTY)):
            return False
        for vote in block["votes"]:
            if vote["voter_id"] in voted or not verify_vote(vote, registry):
                return False
            voted.add(vote["voter_id"])
    return True


class Node:
    def __init__(self, name):
        self.name = name
        self.chain = [new_block(0, [], "0" * 64, 0)]

    def receive_block(self, block, registry):
        """Accept a block only if the resulting chain is still valid."""
        candidate = self.chain + [json.loads(json.dumps(block))]  # own copy
        if is_valid_chain(candidate, registry):
            self.chain = candidate
            return True
        return False


class Election:
    def __init__(self, node_count=5):
        self.nodes = [Node(f"Node-{i + 1}") for i in range(node_count)]
        self.registry = {}  # voter_id -> public key (electoral roll)
        self.wallets = {}   # voter_id -> (salt, pin hash, private key)
        self.pending = []   # signed votes waiting to be mined
        self.turn = 0

    @staticmethod
    def _hash_pin(pin, salt):
        return hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 100_000)

    def register(self, voter_id, pin):
        if not voter_id or len(pin) < 4:
            return "Voter ID is required and PIN needs at least 4 characters."
        if voter_id in self.registry:
            return "This voter is already registered."
        key = Ed25519PrivateKey.generate()
        salt = os.urandom(16)
        self.wallets[voter_id] = (salt, self._hash_pin(pin, salt), key)
        self.registry[voter_id] = key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw).hex()
        return f"Voter {voter_id} registered."

    def consensus(self):
        """Return the valid chain held by a majority of nodes, or None."""
        valid = [n.chain for n in self.nodes
                 if is_valid_chain(n.chain, self.registry)]
        if not valid:
            return None
        tip, count = Counter(c[-1]["hash"] for c in valid).most_common(1)[0]
        if count <= len(self.nodes) // 2:
            return None
        return next(c for c in valid if c[-1]["hash"] == tip)

    def has_voted(self, voter_id):
        votes = list(self.pending)
        for block in self.consensus() or []:
            votes += block["votes"]
        return any(v["voter_id"] == voter_id for v in votes)

    def cast_vote(self, voter_id, pin, candidate):
        wallet = self.wallets.get(voter_id)
        if not wallet or self._hash_pin(pin, wallet[0]) != wallet[1]:
            return "Wrong voter ID or PIN."
        if candidate not in CANDIDATES:
            return "Invalid candidate."
        if self.has_voted(voter_id):
            return "Rejected: you have already voted."
        signature = wallet[2].sign(vote_message(voter_id, candidate)).hex()
        self.pending.append({"voter_id": voter_id, "candidate": candidate,
                             "signature": signature})
        return "Vote signed and added to the pending pool."

    def sync(self):
        """Replace any chain that differs from the majority chain."""
        good = self.consensus()
        if good is None:
            return "No majority. Cannot repair the network."
        fixed = []
        for node in self.nodes:
            if node.chain != good:
                node.chain = json.loads(json.dumps(good))
                fixed.append(node.name)
        return f"Repaired: {', '.join(fixed)}" if fixed else "All nodes agree."

    def mine(self):
        if not self.pending:
            return "No pending votes."
        if self.consensus() is None:
            return "No majority. Mining stopped."
        self.sync()
        proposer = self.nodes[self.turn % len(self.nodes)]  # take turns
        self.turn += 1
        last = proposer.chain[-1]
        block = new_block(last["index"] + 1, self.pending, last["hash"],
                          time.time())
        accepted = sum(n.receive_block(block, self.registry) for n in self.nodes)
        if accepted > len(self.nodes) // 2:
            self.pending = []
        return (f"{proposer.name} mined block {block['index']}; "
                f"accepted by {accepted}/{len(self.nodes)} nodes.")

    def results(self):
        chain = self.consensus()
        if chain is None:
            return "No majority. Results cannot be trusted."
        tally = Counter(v["candidate"] for b in chain for v in b["votes"])
        lines = [f"  {name:<10} {tally[name]}" for name in CANDIDATES]
        return "Confirmed results:\n" + "\n".join(lines)

    def status(self):
        lines = []
        for n in self.nodes:
            state = "VALID" if is_valid_chain(n.chain, self.registry) else "TAMPERED"
            lines.append(f"  {n.name}: {len(n.chain)} blocks, "
                         f"tip {n.chain[-1]['hash'][:12]}, {state}")
        return "\n".join(lines)

    def tamper(self):
        """Attack simulation: change one recorded vote on the first node."""
        for block in self.nodes[0].chain:
            if block["votes"]:
                vote = block["votes"][0]
                index = CANDIDATES.index(vote["candidate"])
                vote["candidate"] = CANDIDATES[(index + 1) % len(CANDIDATES)]
                return "A vote on Node-1 was altered."
        return "Mine at least one vote first."


def demo():
    election = Election()
    for voter, choice in [("V1", "Alice"), ("V2", "Bob"), ("V3", "Alice")]:
        print(election.register(voter, "1234"))
        print(election.cast_vote(voter, "1234", choice))
    print("Double vote ->", election.cast_vote("V1", "1234", "Bob"))
    print(election.mine())
    print(election.results())
    print(election.tamper())
    print(election.status())
    print(election.sync())
    print(election.status())


def menu():
    election = Election()
    options = ("\n1.Register  2.Vote  3.Mine block  4.Results  "
               "5.Node status  6.Tamper  7.Repair  0.Exit")
    actions = {"3": election.mine, "4": election.results,
               "5": election.status, "6": election.tamper, "7": election.sync}
    while True:
        print(options)
        choice = input("Choose: ").strip()
        if choice == "0":
            break
        if choice == "1":
            voter = input("Voter ID: ").strip()
            print(election.register(voter, getpass("Set PIN: ")))
        elif choice == "2":
            voter = input("Voter ID: ").strip()
            pin = getpass("PIN: ")
            for i, name in enumerate(CANDIDATES, 1):
                print(f"  {i}. {name}")
            number = input("Candidate number: ").strip()
            valid = {str(i): n for i, n in enumerate(CANDIDATES, 1)}
            print(election.cast_vote(voter, pin, valid.get(number)))
        elif choice in actions:
            print(actions[choice]())
        else:
            print("Invalid option.")


if __name__ == "__main__":
    try:
        demo() if "--demo" in sys.argv else menu()
    except (KeyboardInterrupt, EOFError):
        print("\nExiting.")
