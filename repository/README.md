# The Update Framework (TUF) for Private Sigstore

How to use TUF to securely distribute, revoke, and rotate the Trusted Root for any private Sigstore.

Instructions:
1. [Set up a local Fulcio instance](https://github.com/sigstore/fulcio/blob/main/docs/setup.md#setting-up-a-local-fulcio-instance)
    1. [Note where the Fulcio CT Log public key file lives](https://github.com/sigstore/fulcio/blob/main/docs/setup.md#calling-the-fulcio-api) (`$SIGSTORE_CT_LOG_PUBLIC_KEY_FILE`)
1. `pipenv shell`
1. `pipenv install`
1. `rm metadata/targets/*.trusted_root.json`
1. `./init.py --fulcio-ctlog-pubkey=$1`
1. `python -m http.server 8080 --directory metadata`