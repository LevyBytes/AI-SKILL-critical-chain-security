# Stand-in components

Many chains need a component the operator chooses and trusts, such as an identity provider, a mail or webhook service, a payment gateway, an object store or an API. A stand-in replaces that component on loopback, so a harness can drive the target's code path without a real service, a real account or a network route.

## What a stand-in proves

A stand-in proves what the target does with a response, not that a real component ever sends it. Keep every transition shown only through a stand-in `deferred` in the closure table, and record the component's behavior as a [deployment condition](primitive-ledger.md#deployment-conditions). Set the condition's configuration and evidence from the real component's documentation, its defaults or a real instance in the lab. A run that used a stand-in records `STAND_IN`, and the result-block checker reports the transition as deferred.

## Declared routes

`StandIn.from_spec()` in `scripts/proof_harness.py` reads a JSON spec with a `name`, `routes` and an optional `unmatched_status`, `404` by default. Each route has a `method`, an exact `path`, an optional `status` and `headers`, and a `json` or a `text` body. `{base_url}` in a header or body becomes the stand-in's own loopback address, which discovery documents and callbacks need. Start from [the synthetic identity-provider example](../assets/stand-in.example.json).

```python
with StandIn.from_spec(spec) as provider:
    provider.record(run)
    configure_target(issuer=provider.base_url)
    response = Session().get(target_url + "/login")
```

## Dynamic replies

When a reply depends on the request, such as a token bound to a nonce or a signed webhook, pass `handlers` keyed by method and path. A handler receives the method, path, query, headers and body, and returns a status, headers and a body. A handler that raises produces a 500 reply and a harness error when the stand-in stops, so a defect in the stand-in never reads as target behavior.

## Rules

- Run the stand-in inside the [OpenVMM](source-provenance.md#openvmm) guest with the harness, and listen only on the guest's loopback; the stand-in binds `127.0.0.1` on a free port.
- Implement only the behavior the transition needs, and write down which real implementations behave that way and which do not.
- Never copy a real service's keys, tokens, certificates or customer data into a stand-in; generate synthetic ones in the lab.
- Read `requests` for what the target sent: methods, redacted URLs and headers, and body digests.
- Keep the spec and the handlers with the harness source and the captured run.
