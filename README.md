<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://github.com/relays-to/dkim2/raw/main/docs/images/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://github.com/relays-to/dkim2/raw/main/docs/images/logo-light.svg">
    <img alt="dkim2" src="https://github.com/relays-to/dkim2/raw/main/docs/images/logo-light.svg" width="420">
  </picture>
</p>

# dkim2

[![PyPI](https://img.shields.io/pypi/v/dkim2.svg)](https://pypi.org/project/dkim2/)
[![Python](https://img.shields.io/pypi/pyversions/dkim2.svg)](https://pypi.org/project/dkim2/)
[![License](https://img.shields.io/badge/license-AGPLv3%2B-blue.svg)](LICENSE)

dkim2 signs and verifies email with the DKIM2 standard in Python. It has a dkimpy-style API.
It accepts only `sha512` Message-Instance hashes, `rsa-sha256` with RSA keys of 3072 bits or more, and `mldsa44` signatures.

## Usage

Install the package:

```console
uv add dkim2
```

Sign a message. Pass the envelope sender and recipients to record the Chain of Custody.

```python
import dkim2

signed = (
    dkim2.sign(
        message,
        b"selector",
        b"example.com",
        private_key,
        mail_from=b"<sender@example.com>",
        recipients=[b"<recipient@example.net>"],
    )
    + message
)
```

Verify the message with a DNS callback:

```python
def dns_lookup(name: bytes, timeout: float = 5):
    return records.get(name, [])


ok = dkim2.verify(signed, dnsfunc=dns_lookup)
result = dkim2.verify_result(signed, dnsfunc=dns_lookup)
print(result.status, result.message)
```

For the class API, use `dkim2.DKIM2`.
