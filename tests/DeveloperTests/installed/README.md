# Installed Linux startup and replay tests

From the root of a clean checkout, set `IMAGE` to the ID or tag of a trusted
local Linux/amd64 SDK image. Use a local Docker engine with ext4-backed volumes.

~~~sh
bash tests/DeveloperTests/installed/run-linux.sh "$IMAGE" startup
bash tests/DeveloperTests/installed/run-linux.sh "$IMAGE" publication
bash tests/DeveloperTests/installed/run-linux.sh "$IMAGE" replay
~~~

Each command streams committed sources from HEAD into a fresh container.
Uncommitted changes are excluded. The container runs offline, with no pulls
or host bind mounts. Provisioning runs as root inside the disposable container.
The build, service, management client and native test run as the image's
unprivileged `app` user. Docker removes the container and anonymous volumes
on exit. Redirect stdout and stderr to a local file to retain the results.

Use the [Linux package recipe](../../../build/installation/package-linux.sh)
toolchain. The tested Ubuntu 24.04 image has .NET SDK 10.0.403 and runtime
10.0.14 under `/usr/share/dotnet`, `app` with home `/home/app`, GCC 13 with
development headers, make, Tcl 8.6, binutils, Python 3, OpenSSL 3, util-linux,
Bash, coreutils, tar and gzip. Cache BouncyCastle.Cryptography 2.7.0 and
SharpCompress 1.0.0 as NuGet packages in `/opt/uddl-nuget` before running.
The package recipe uses the repository lock files.

- **startup** builds the default package. It checks the installed service's
  HOST records and socket before authenticating a client. A first open may
  require reconstruction. Only the documented replay refusal permits waiting
  for a consistent generation and opening a fresh handle. The test checks
  DATABASE records for that instance and generation. Each stage allows 300 s.
- **publication** uses the default package. After startup it sets projection
  delay to zero and commits the table schema first. The verified signed
  history at that point is the baseline, regardless of the schema event count.
  A second transaction inserts three typed rows and commits them together.
  The test checks the native result and reads the rows on a fresh connection.
  After shutdown it identifies the row request by the three new signed
  INSERT_ROW IDs and joins the [publication and ACK records](../../../docs/architecture/UDDL_EVENT_LOG_CONTRACT.md#6-publication-correlation-and-commit-termination)
  from both log destinations. It checks the exact ACK ranges received
  for this request and attempt, counts each position once, and checks the
  final ACK against the completion decision.
  A negative control substitutes an unrelated ACK ID in memory only.
- **replay** builds a separate package with `UddlReplayTest=true` and repeats
  startup. Only its service inherits the private [replay control channel](../../../docs/architecture/SQLite_Architecture_and_Implementation_Plan.md#193-test-only-replay-hold).
  The test sets projection delay to zero and commits the schema, then commits
  all three rows in a second transaction. It checks their types and values
  and verifies the original Ed25519 signatures. With replay held and no
  admitted generation,
  a fresh OPEN must report `SQLITE_BUSY` and `REPLAY_IN_PROGRESS`. After
  release, an unstepped statement must report `SQLITE_ABORT` and
  `REPLAY_CONNECTION_RETIRED`. A new connection must read the same integer,
  text and binary values from a new generation with unchanged signed history.

A successful run ends with **PASS** after client and service shutdown. A
nonzero exit during BUILD or SETUP leaves subsequent behavior untested.
Use the last phase and native diagnostics to distinguish a missing prerequisite
from an observed failure. The replay control exchange has a single 120 s
limit. The outer 30-minute timeout bounds the whole disposable run. No
test retries a write or replay request.
