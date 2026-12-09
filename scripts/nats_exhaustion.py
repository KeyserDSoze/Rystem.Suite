"""Read-only exhaustion discovery for the isolated JetStream fixture."""
import base64
import binascii
import json
import re
import struct
from dataclasses import dataclass

ADVISORY = "$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.EVENTS.IDENTITY"
MAX_SEQUENCE = (1 << 63) - 1
KIND = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*", re.ASCII)


def positive_sequence(value):
    if type(value) is not int or not 1 <= value <= MAX_SEQUENCE:
        raise ValueError("invalid broker sequence")
    return value


def validate_advisory(subject, data):
    if (subject != ADVISORY or not isinstance(data, dict)
            or data.get("type") != "io.nats.jetstream.advisory.v1.max_deliver"
            or data.get("stream") != "EVENTS" or data.get("consumer") != "IDENTITY"
            or type(data.get("deliveries")) is not int or data["deliveries"] != 5):
        raise ValueError("unexpected exhaustion advisory")
    return positive_sequence(data.get("stream_seq"))


def validate_frame(org, subject, frame):
    if (not isinstance(org, str) or not re.fullmatch(r"[0-9a-f]{32}", org)
            or org == "0" * 32 or not isinstance(frame, bytes)
            or not 53 <= len(frame) <= 65636 or frame[:4] != b"RSE\x01"
            or frame[4:20] == bytes(16) or frame[20:36] != bytes.fromhex(org)):
        raise ValueError("invalid scoped frame")
    app, kind_size, version, timestamp, payload_size = struct.unpack(">BBHQI", frame[36:52])
    if (app != 1 or not 1 <= kind_size <= 48 or version == 0
            or not 1 <= timestamp <= MAX_SEQUENCE or payload_size > 65536
            or len(frame) != 52 + kind_size + payload_size):
        raise ValueError("invalid canonical frame")
    try:
        kind = frame[52:52 + kind_size].decode("ascii")
    except UnicodeDecodeError as error:
        raise ValueError("invalid event kind") from error
    if not KIND.fullmatch(kind) or subject != f"rsuite.events.v1.{org}.identity.{kind}.v{version}":
        raise ValueError("invalid canonical event route")


def retained(client, stream, sequence, max_size):
    positive_sequence(sequence)
    result = client.request(f"$JS.API.STREAM.MSG.GET.{stream}",
                            json.dumps({"seq": sequence}).encode())
    if not isinstance(result, dict) or "error" in result:
        raise ValueError("retained message unavailable")
    message = result.get("message")
    if (not isinstance(message, dict) or type(message.get("seq")) is not int
            or message["seq"] != sequence or not isinstance(message.get("subject"), str)
            or not isinstance(message.get("data"), str)
            or len(message["data"]) > 4 * ((max_size + 2) // 3)):
        raise ValueError("unexpected retained response")
    try:
        body = base64.b64decode(message["data"], validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("invalid retained encoding") from error
    if len(body) > max_size:
        raise ValueError("retained body exceeds bound")
    return message["subject"], body


@dataclass(frozen=True, repr=False)
class RetainedEvent:
    sequence: int
    subject: str
    frame: bytes


def discover(client, org, advisory_sequence):
    """Observe retained evidence only; never ACK, delete, requeue or mutate."""
    subject, body = retained(client, "EXHAUSTION", advisory_sequence, 4096)
    try:
        advisory = json.loads(body)
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError("malformed advisory") from error
    sequence = validate_advisory(subject, advisory)
    route, frame = retained(client, "EVENTS", sequence, 65636)
    validate_frame(org, route, frame)
    return RetainedEvent(sequence, route, frame)
