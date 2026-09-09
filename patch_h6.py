with open("backend/main.py", "r") as f:
    content = f.read()

content = content.replace(
    "@app.post(\"/capture/stop\")\nasync def capture_stop() -> dict[str, Any]:",
    "@app.post(\"/capture/stop\")\nasync def capture_stop(_: None = Depends(_check_rate_limit)) -> dict[str, Any]:"
)
content = content.replace(
    "@app.post(\"/stats/batch\")\nasync def stats_batch(req: BatchStatsRequest) -> dict[str, Any]:",
    "@app.post(\"/stats/batch\")\nasync def stats_batch(req: BatchStatsRequest, _: None = Depends(_check_rate_limit)) -> dict[str, Any]:"
)

with open("backend/main.py", "w") as f:
    f.write(content)

