"""
Error reporting to Sentry, configured by SENTRY_DSN, SENTRY_ENVIRONMENT and SENTRY_RELEASE.

Without SENTRY_DSN nothing happens and sentry-sdk is not even imported. Events are rebuilt from a
short list of technical fields, exception messages are never sent: they can quote anything (API
answers, command output, webhook URLs), and names or addresses cannot be filtered reliably.
Nothing here may raise into the application.
"""
import collections
import os
import re
import sys
import threading
import time
import urllib.error

FLUSH_TIMEOUT = 5  # seconds
REPEAT_AFTER = 3600  # the same error is sent once per process and this period
REMOVED = "[removed]"
TEST_MARK = "ORCA-SENTRY-TEST"
TEST_ENVIRONMENTS = ("testing", "production")
TEST_RELEASE = re.compile(r"[A-Za-z0-9_.@+:-]+")
# sentry-sdk is installed here in the image, apart from the packages of the scanners and the AI tools
LIB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib")

_sdk = None
_sent = {}
_lock = threading.Lock()


def _log(msg):
    print(f"error reporting: {msg}", file=sys.stderr, flush=True)


def _status(error):
    """HTTP status carried by an exception, or None."""
    for name in ("status", "code"):
        value = getattr(error, name, None)
        if isinstance(value, int):
            return value
    return None


def is_expected(error):
    """403/404, interrupted or aborted requests and postponed work are not errors of this application."""
    if isinstance(error, (KeyboardInterrupt, ConnectionError, TimeoutError)):
        return True
    if isinstance(error, urllib.error.URLError) and isinstance(getattr(error, "reason", None),
                                                               (ConnectionError, TimeoutError)):
        return True
    return _status(error) in (403, 404) or getattr(error, "deferred", False) is True


def _frame(frame):
    out = {k: frame[k] for k in ("filename", "function", "module", "lineno", "in_app") if k in frame}
    if os.path.isabs(out.get("filename") or ""):
        out["filename"] = os.path.basename(out["filename"])
    return out


def _exception(value):
    out = {k: value[k] for k in ("type", "module") if k in value}
    out["value"] = REMOVED
    mechanism = value.get("mechanism") or {}
    out["mechanism"] = {k: mechanism[k] for k in ("type", "handled", "exception_id", "parent_id",
                                                  "is_exception_group") if k in mechanism}
    frames = (value.get("stacktrace") or {}).get("frames")
    if frames:
        out["stacktrace"] = {"frames": [_frame(f) for f in frames]}
    return out


def _test_message():
    """The text of the test event, or None when the environment or release does not allow one."""
    environment = os.environ.get("SENTRY_ENVIRONMENT") or ""
    release = os.environ.get("SENTRY_RELEASE") or ""
    if environment not in TEST_ENVIRONMENTS or not TEST_RELEASE.fullmatch(release):
        return None
    return f"{TEST_MARK} {environment} {release}"


def _clean(event, hint):
    """A new event holding only technical fields. Returns None to drop it.

    Only errors leave, plus the test event: an info message with exactly the expected text.
    """
    error = (hint.get("exc_info") or (None, None, None))[1]
    if error is not None and is_expected(error):
        return None
    out = {k: event[k] for k in ("event_id", "timestamp", "level", "platform", "release", "environment",
                                 "sdk", "fingerprint") if k in event}
    values = [_exception(v) for v in (event.get("exception") or {}).get("values") or []]
    if values:
        status = _status(error)
        if status is not None:
            values[-1]["value"] = f"HTTP {status}"
        out["exception"] = {"values": values}
    message = event.get("message")
    is_test = not values and event.get("level") == "info" and bool(message) and message == _test_message()
    if not is_test and event.get("level") not in ("error", "fatal"):
        return None
    if not values:
        out["message"] = message if is_test else REMOVED
    return out


def _repeated(event):
    values = (event.get("exception") or {}).get("values") or []
    key = (tuple(event.get("fingerprint") or ()), event.get("message"), tuple(
        (v.get("type"), tuple((f.get("filename"), f.get("function"), f.get("lineno"))
                              for f in (v.get("stacktrace") or {}).get("frames") or []))
        for v in values))
    now = time.monotonic()
    with _lock:
        for old in [k for k, at in _sent.items() if now - at >= REPEAT_AFTER]:
            del _sent[old]
        if key in _sent:
            return True
        _sent[key] = now
    return False


def remove_personal_data(event, hint):
    try:
        clean = _clean(event, hint)
        return None if clean is None or _repeated(clean) else clean
    except Exception:  # noqa: BLE001 - an event that cannot be filtered is dropped
        return None


def init():
    """Start the SDK when SENTRY_DSN is set. Returns True when errors are being reported."""
    global _sdk
    dsn = os.environ.get("SENTRY_DSN")
    if _sdk is not None or not dsn:
        return _sdk is not None
    try:
        if os.path.isdir(LIB) and LIB not in sys.path:
            sys.path.insert(0, LIB)
        import sentry_sdk
        from sentry_sdk.integrations.atexit import AtexitIntegration
        from sentry_sdk.integrations.dedupe import DedupeIntegration
        from sentry_sdk.integrations.excepthook import ExcepthookIntegration
        from sentry_sdk.integrations.threading import ThreadingIntegration
        from sentry_sdk.transport import HttpTransport

        class ShortTimeoutTransport(HttpTransport):
            TIMEOUT = FLUSH_TIMEOUT

            def __init__(self, options):
                super().__init__(options)
                self.delivered = collections.deque(maxlen=100)  # ids of events Sentry accepted

            def _handle_response(self, response, envelope):  # flush() does not say whether anything arrived
                super()._handle_response(response, envelope)
                if 200 <= response.status < 300 and envelope is not None:
                    self.delivered.append(envelope.headers.get("event_id"))

        sentry_sdk.init(
            dsn=dsn,
            environment=os.environ.get("SENTRY_ENVIRONMENT") or None,
            release=os.environ.get("SENTRY_RELEASE") or None,
            shutdown_timeout=2,
            transport=ShortTimeoutTransport,
            sample_rate=1.0,
            before_send=remove_personal_data,
            data_collection={
                "user_info": False, "cookies": {"mode": "off"}, "http_headers": {"request": {"mode": "off"}},
                "http_bodies": [], "url_query_params": {"mode": "off"}, "stack_frame_variables": False,
                "frame_context_lines": 0, "database_query_data": False, "queues": False,
                "graphql": {"document": False, "variables": False}, "gen_ai": {"inputs": False, "outputs": False},
                "mcp": {"inputs": False, "outputs": False},
            },
            # Only what catches errors. The other default integrations add tracing headers to outgoing
            # requests and child processes, and turn log records into events.
            default_integrations=False,
            auto_enabling_integrations=False,
            integrations=[AtexitIntegration(), DedupeIntegration(), ExcepthookIntegration(),
                          ThreadingIntegration()],
            attach_stacktrace=False,
            max_breadcrumbs=0,
            auto_session_tracking=False,
            send_client_reports=False,
        )
        _sdk = sentry_sdk
    except Exception as e:  # noqa: BLE001 - reporting must never stop the application
        _log(f"disabled, cannot start ({type(e).__name__})")  # the message could quote the DSN
    return _sdk is not None


def report(error, fingerprint=None):
    """Report a caught error. Does nothing when reporting is off."""
    if _sdk is None:
        return
    try:
        with _sdk.new_scope() as scope:
            if fingerprint:
                scope.fingerprint = fingerprint
            _sdk.capture_exception(error)
    except Exception as e:  # noqa: BLE001
        _log(f"could not report ({type(e).__name__})")


def send_test():
    """Send the test event and wait for it. Returns None once Sentry accepted it, else why it did not."""
    text = _test_message()
    if text is None:
        return "SENTRY_ENVIRONMENT must be testing or production and SENTRY_RELEASE a release name without spaces"
    if not init():
        return "reporting is off (SENTRY_DSN is empty or the SDK cannot start)"
    try:
        event_id = _sdk.capture_message(text, level="info")
        if event_id is None:
            return "the event was dropped before sending"
        _sdk.flush(timeout=FLUSH_TIMEOUT)
        if event_id not in _sdk.get_client().transport.delivered:
            return "Sentry did not confirm it (unreachable, rejected, rate limited or timed out)"
    except Exception as e:  # noqa: BLE001
        return f"could not send ({type(e).__name__})"
    return None


def send_test_after_deploy(state_dir):
    """On testing only, at most once per release. Returns None unless the event should have gone out."""
    release = os.environ.get("SENTRY_RELEASE") or ""
    if os.environ.get("SENTRY_ENVIRONMENT") != "testing" or not os.environ.get("SENTRY_DSN"):
        return None
    marker = os.path.join(state_dir, "sentry-test-release")
    try:
        with open(marker) as f:
            if f.read() == release:
                return None
    except FileNotFoundError:
        pass
    if _test_message() is None or not init():
        return send_test()
    os.makedirs(state_dir, exist_ok=True)
    with open(marker, "w") as f:  # before sending: at most once
        f.write(release)
    return send_test()
