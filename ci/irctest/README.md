# irctest in CI

The `irctest` job in `.github/workflows/ci.yml` runs the
[irctest](https://github.com/progval/irctest) conformance suite
(`not implementation-specific and not deprecated`) against a release build.

- `ferrixd.py` — the irctest controller (copied into
  `irctest/controllers/` by the job; to be upstreamed). If the server exits
  before it listens itself (checked on Linux by its own listening socket,
  or that of its `faketime` wrapper's child, in `/proc`; where there is no
  `/proc`, a TCP connection is the check, and another process's listener
  can pass it), for example because another
  process took a port picked for it, the controller starts it again, up to
  three times: on a fresh TLS port when the controller picked that one. The
  ports irctest picks stay as they are, since its clients connect to them.
- `expected-failures.txt` — the accepted failures (none); any failure fails
  CI. `ServicesLinksTestCase` is deselected: it expects a separate services
  server linked as `My.Little.Services`, and ferrixd's services are built in.
- `compare.py` — compares the JUnit report with that list and writes the
  job summary.

Install `faketime` (libfaketime) so the time-dependent tests run fast; without
it they wait in real time. Unset `HTTP(S)_PROXY` when running locally behind a
proxy: the WebSocket tests' client would otherwise send its connections there.

Run it locally:

```sh
cargo build --release -p ferrixd
git clone https://github.com/progval/irctest && cd irctest
pip install -r requirements.txt
cp ../ferrixd/ci/irctest/ferrixd.py irctest/controllers/ferrixd.py
FERRIXD_BIN=../ferrixd/target/release/ferrixd \
  pytest --controller irctest.controllers.ferrixd \
  -m 'not implementation-specific and not deprecated' \
  -k 'not ServicesLinksTestCase' --junitxml=irctest.xml
python3 ../ferrixd/ci/irctest/compare.py irctest.xml
```
