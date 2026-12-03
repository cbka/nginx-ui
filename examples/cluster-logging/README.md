# Optional cluster event collection

These standalone Docker Compose and Helm examples collect normalized security
events from multiple Nginx UI nodes with Grafana Alloy and Loki. No Grafana dashboard,
Security Center plugin or changes to Nginx UI's built-in log analytics are
required. Do not start it for a single-node installation unless you want it.

> **Provenance:** This example is adapted from an earlier fork of Nginx UI and
> was developed with AI assistance. It is an opt-in deployment example, not
> a production or high-availability reference.

## Provide event files

Make each trusted node's normalized JSON Lines event file available under
`events/<node-id>/security-events.jsonl` on the Compose host. Node IDs must be
unique and contain only letters, digits, dots, underscores or hyphens. The
directory supplies the Loki `node` label. Use RFC 3339 event timestamps in
`event_time`; if missing or invalid, Alloy uses collection time.

This example is the collector and receiver, not an event producer. A stock Nginx
UI deployment does not create these files. Separate hosts need an existing
forwarding or spool mechanism; the Compose stack does not mount remote hosts or
collect raw access logs. Supply only normalized records with sensitive values
removed. Alloy forwards record bodies as provided.

## Docker Compose

From this directory:

```sh
mkdir -p events
docker compose config -q
docker compose up -d
```

Loki is reachable only from the host loopback interface and the Compose network.
It has no authentication in this example. Do not expose port 3100 externally.
Storage and collection positions persist in named volumes. The single Loki
instance uses local storage and retains events for 48 hours; it is not an HA
or production Kubernetes deployment.

## Smoke test with two synthetic nodes

Run against a fresh example instance. No real traffic or Security Center is needed.

```sh
mkdir -p events/demo-a events/demo-b
for node in demo-a demo-b; do
  printf '{"event_time":"%s","message":"synthetic smoke event"}\n' \
    "$(date -u +%FT%TZ)" >> "events/$node/security-events.jsonl"
done
curl -fsSG http://127.0.0.1:3100/loki/api/v1/query_range \
  --data-urlencode 'query={job="nginx-ui-security",node=~"demo-a|demo-b"}' |
  jq -e '[.data.result[].stream.node] | unique == ["demo-a","demo-b"]'
```

Wait for Loki readiness and Alloy's file discovery before querying; retry the
query if the files were just created. Use `docker compose down` to stop without
deleting the volumes.

## Kubernetes (optional Helm chart)

Install the example separately from the main Nginx UI Helm release. Provide a
claim in the same namespace that your trusted forwarder populates with
`<node-id>/security-events.jsonl`. Use storage that supports your producer and
collector access pattern (for example RWX for concurrent mounts from different
nodes). Ensure the collector can read the normalized event files as UID/GID
10001. The chart provisions separate persistent storage for Loki and Alloy
positions using the namespace's default storage class.

```sh
helm lint ./helm --set events.existingClaim=normalized-events
helm upgrade --install cluster-logging ./helm --set events.existingClaim=normalized-events
kubectl port-forward --address 127.0.0.1 pod/cluster-logging-0 3100:3100
```

Alloy and Loki share a pod, talking over loopback. The headless Service is for
StatefulSet identity; Loki does not listen on the pod's network address. No
Ingress or public endpoint is installed. Restrict permission to port-forward
to authorized operators. Use the same query as in the Compose smoke test to
verify node labels after writing synthetic events to the input claim. The
example does not arrange log shipping from remote nodes or deploy an event
producer. It is a single-replica deployment backed by persistent local-format
Loki storage, not a Loki HA chart.
