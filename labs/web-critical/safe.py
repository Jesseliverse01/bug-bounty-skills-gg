# Lab fixture: guarded shapes, no lane should fire.
ALLOWED = {"https://example.com/feed"}


def check(url):
    if url not in ALLOWED:
        raise ValueError("not allowlisted")
    return True
