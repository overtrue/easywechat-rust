"""Regenerate independent offline AES-CBC vectors with system OpenSSL.

Uses the WeCom public sample EncodingAESKey/token and deterministic test randomness.
Prints JSON to stdout; no network or production credentials are used.
"""
import base64
import hashlib
import json
import struct
import subprocess

KEY = base64.b64decode("jWmYm7qr5nMoAUwZRjGtBxmz3KA1tkAj3ykkR6q2B2C=")
TOKEN = "QDG6eK"
TIMESTAMP = "1409659589"
NONCE = "263014780"


def vector(name, plaintext, receiver):
    message = plaintext.encode()
    framed = b"0123456789abcdef" + struct.pack("!I", len(message)) + message + receiver.encode()
    padding = 32 - len(framed) % 32
    framed += bytes([padding]) * padding
    encrypted = subprocess.run(
        ["openssl", "enc", "-aes-256-cbc", "-K", KEY.hex(), "-iv", KEY[:16].hex(), "-nopad"],
        input=framed, capture_output=True, check=True,
    ).stdout
    encoded = base64.b64encode(encrypted).decode()
    signature = hashlib.sha1("".join(sorted([TOKEN, TIMESTAMP, NONCE, encoded])).encode()).hexdigest()
    return {"name": name, "plaintext": plaintext, "receiver": receiver, "encrypted": encoded, "msg_signature": signature}


ticket = "<xml><SuiteId>suite-fixture</SuiteId><InfoType>suite_ticket</InfoType><TimeStamp>1409659589</TimeStamp><SuiteTicket>pushed-ticket-fixture</SuiteTicket></xml>"
created = "<xml><SuiteId>suite-fixture</SuiteId><InfoType>create_auth</InfoType><TimeStamp>1409659589</TimeStamp><AuthCode>auth-code-fixture</AuthCode></xml>"
vectors = [
    vector("suite_ticket", ticket, "suite-fixture"),
    vector("create_auth", created, "suite-fixture"),
    vector("wrong_receiver", ticket, "wx5823bf96d3bd56c7"),
    vector("wrong_suite_field", ticket.replace("<SuiteId>suite-fixture", "<SuiteId>other-suite"), "suite-fixture"),
    vector("missing_suite_field", ticket.replace("<SuiteId>suite-fixture</SuiteId>", ""), "suite-fixture"),
    vector("empty_ticket", ticket.replace("pushed-ticket-fixture", ""), "suite-fixture"),
    vector("suite_echo", "suite-echo-fixture", "suite-fixture"),
    vector("corp_message", "<xml><ToUserName>authorized-corp</ToUserName><FromUserName>member</FromUserName><MsgType>text</MsgType><Content>hello</Content></xml>", "authorized-corp"),
]
print(json.dumps({"timestamp": TIMESTAMP, "nonce": NONCE, "vectors": vectors}, indent=2))
