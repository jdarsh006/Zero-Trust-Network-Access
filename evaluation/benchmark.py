"""RQ2 - What performance cost do repeated authorization and step-up add?

Conditions (independent variable), dependent measure = client-observed
latency per request (ms):

  direct_resource   resource called directly with a pre-issued assertion
                    (cost of the resource itself; not a deployable path)
  perimeter_gateway login-once gateway: verifies the JWT signature only, then
                    forwards (no device proof, no introspection, no PDP)
  zero_trust_pep    full PEP path: token + device proof + IdP introspection +
                    PIP lookups + PDP decision + signed assertion
  step_up_flow      extra cost of a challenge: step-up call + retried request
  pdp_engine_only   the pure decide() function, no I/O

Controls: same machine, same user/device/resource (internal dataset read),
warm-up requests discarded, services on loopback, logging enabled.

    python evaluation/benchmark.py --mode inprocess      # no servers needed
    python evaluation/benchmark.py --mode http           # services from run_all.py must be up
Outputs: evaluation/results/benchmark_<mode>_raw.csv, benchmark_<mode>_summary.csv, benchmark_<mode>.png
"""
from __future__ import annotations

import argparse
import csv
import json
import platform
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(Path(__file__).parent))

from flask import Flask, Response, request  # noqa: E402

from ztna.common import assertion as zassert  # noqa: E402
from ztna.common import keys, tokens  # noqa: E402
from ztna.common.config import Settings  # noqa: E402
from ztna.common.transport import ServiceClient  # noqa: E402
from ztna.lab.scenarios import CAMPUS, ScenarioEnv  # noqa: E402
from ztna.lab.stack import SERVICES, http_client  # noqa: E402

OUT = Path(__file__).parent / "results"
PATH = "/research/datasets/ds-int-002"


def perimeter_gateway(settings: Settings, research: ServiceClient) -> Flask:
    """Login-once baseline used ONLY for measurement: trusts any valid token."""
    app = Flask("perimeter")
    idp_pub = keys.load_public(settings.keys_dir, "idp")
    pep_key = keys.load_private(settings.keys_dir, "pep")

    @app.get("/research/datasets/<ds>")
    def fwd(ds):
        try:
            claims = tokens.verify((request.headers.get("Authorization") or "")[7:], idp_pub,
                                   clock=settings.clock, audience="zt-pep", issuer="zt-idp")
        except tokens.TokenError:
            return Response(status=401)
        up = f"/datasets/{ds}"
        a = zassert.issue(pep_key, audience="research-api", subject=claims["sub"], role="unknown",
                          resource=f"research:dataset:{ds}", action="read", method="GET", path=up,
                          decision_id="perimeter", clock=settings.clock)
        r = research.get(up, headers={zassert.ASSERTION_HEADER: a})
        return Response(r.body, status=r.status, content_type=r.content_type)

    return app


def summarise(name: str, xs: list[float]) -> dict:
    xs_sorted = sorted(xs)
    p95 = xs_sorted[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))]
    return {"condition": name, "n": len(xs), "mean_ms": round(statistics.mean(xs), 3),
            "median_ms": round(statistics.median(xs), 3), "p95_ms": round(p95, 3),
            "stdev_ms": round(statistics.stdev(xs), 3) if len(xs) > 1 else 0.0,
            "min_ms": round(min(xs), 3), "max_ms": round(max(xs), 3)}


def timed(fn, n: int, warmup: int = 10, expect: int | None = 200) -> list[float]:
    for _ in range(warmup):
        fn()
    out = []
    for _ in range(n):
        t = time.perf_counter()
        r = fn()
        out.append((time.perf_counter() - t) * 1000)
        if expect is not None and r is not None and getattr(r, "status", expect) != expect:
            raise RuntimeError(f"unexpected status {r.status}: {r.body[:200]!r}")
    return out


def run(env: ScenarioEnv, settings: Settings, perimeter: ServiceClient, n: int, n_stepup: int,
        advance=None) -> dict[str, list[float]]:
    res: dict[str, list[float]] = {}
    env.refresh_all_posture()
    pep_key = keys.load_private(settings.keys_dir, "pep")

    def direct():
        a = zassert.issue(pep_key, audience="research-api", subject="u-2001", role="researcher",
                          resource="research:dataset:ds-int-002", action="read", method="GET",
                          path="/datasets/ds-int-002", decision_id="bench", clock=settings.clock)
        return env.clients["research-api"].get("/datasets/ds-int-002", headers={zassert.ASSERTION_HEADER: a})

    res["direct_resource"] = timed(direct, n)

    c = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
    res["perimeter_gateway"] = timed(
        lambda: perimeter.get(PATH, headers={"Authorization": f"Bearer {c.access_token}"}), n)

    # new session every 40 requests so the request-rate risk signal does not confound latency
    zt: list[float] = []
    while len(zt) < n:
        c = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
        zt += timed(lambda: c.get(PATH), min(40, n - len(zt)), warmup=2)
    res["zero_trust_pep"] = zt

    # step-up: a confidential read without MFA is challenged; measure step-up + retry
    steps = []
    for _ in range(n_stepup):
        c = env.login("ravi.researcher", "dev-ravi-laptop", CAMPUS)
        first = c.get("/research/datasets/ds-conf-003")
        assert first.status == 401, first.body
        for _attempt in range(3):
            code = env.next_otp("ravi.researcher")  # any wait for a fresh TOTP step happens outside the timer
            t = time.perf_counter()
            ok = c.step_up(code=code).status == 200
            if ok:
                assert c.get("/research/datasets/ds-conf-003").status == 200
                steps.append((time.perf_counter() - t) * 1000)
                break  # failed attempts (step already spent in an earlier run) are discarded
        if advance:
            advance(31)
            env.refresh_all_posture()
    res["step_up_flow"] = steps

    from population import load_policy, make_input
    from ztna.pdp.engine import decide
    policy = load_policy()
    inp, now = make_input("campus_managed", "managed_compliant", "fresh", 0, "day", 0,
                          "research:dataset:ds-conf-003")
    res["pdp_engine_only"] = timed(lambda: decide(inp, policy, now), n * 10, expect=None)
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["inprocess", "http"], default="inprocess")
    ap.add_argument("-n", type=int, default=300)
    ap.add_argument("--stepup", type=int, default=30)
    args = ap.parse_args()
    OUT.mkdir(exist_ok=True)

    if args.mode == "inprocess":
        from conftest import WORKING_HOURS_EPOCH, FakeClock
        from ztna.lab.setup import setup_lab
        from ztna.lab.stack import build_inprocess
        clock = FakeClock(WORKING_HOURS_EPOCH)
        settings = Settings(home=Path(tempfile.mkdtemp()) / "h", clock=clock)  # production scrypt cost
        creds = setup_lab(settings, ROOT / "config" / "policy.json")
        stack = build_inprocess(settings)
        env = ScenarioEnv(settings, stack.clients, creds, advance=clock.advance)
        perimeter = ServiceClient("perimeter", app=perimeter_gateway(settings, stack.clients["research-api"]))
        results = run(env, settings, perimeter, args.n, args.stepup, advance=clock.advance)
    else:
        from werkzeug.serving import make_server
        settings = Settings.from_env()
        creds = json.loads((settings.lab_dir / "credentials.json").read_text())
        clients = {n: http_client(settings, n) for n in SERVICES}
        env = ScenarioEnv(settings, clients, creds)
        server = make_server("127.0.0.1", 8090, perimeter_gateway(settings, clients["research-api"]), threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        perimeter = ServiceClient("perimeter", base_url="http://127.0.0.1:8090")
        try:
            results = run(env, settings, perimeter, args.n, args.stepup)
        finally:
            server.shutdown()

    with (OUT / f"benchmark_{args.mode}_raw.csv").open("w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["condition", "i", "latency_ms"])
        for k, xs in results.items():
            for i, x in enumerate(xs):
                w.writerow([k, i, round(x, 4)])
    summary = [summarise(k, v) for k, v in results.items()]
    with (OUT / f"benchmark_{args.mode}_summary.csv").open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(summary[0]))
        w.writeheader()
        w.writerows(summary)
    env_info = {"mode": args.mode, "python": platform.python_version(), "platform": platform.platform(),
                "processor": platform.processor() or platform.machine()}
    (OUT / f"benchmark_{args.mode}_environment.json").write_text(json.dumps(env_info, indent=2))
    print(json.dumps(env_info))
    for s in summary:
        print(f"  {s['condition']:18s} n={s['n']:5d} mean={s['mean_ms']:8.3f} median={s['median_ms']:8.3f} "
              f"p95={s['p95_ms']:8.3f} sd={s['stdev_ms']:7.3f} ms")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        keys_ = ["direct_resource", "perimeter_gateway", "zero_trust_pep", "step_up_flow"]
        fig, ax = plt.subplots(figsize=(8, 4.5))
        ax.boxplot([results[k] for k in keys_], showfliers=False)
        ax.set_xticks(range(1, len(keys_) + 1), [k.replace("_", "\n") for k in keys_])
        ax.set_ylabel("latency per request (ms)")
        ax.set_title(f"Request latency by enforcement model ({args.mode})")
        for s in ("top", "right"):
            ax.spines[s].set_visible(False)
        fig.tight_layout()
        fig.savefig(OUT / f"benchmark_{args.mode}.png", dpi=150)
    except ImportError:
        pass


if __name__ == "__main__":
    main()
