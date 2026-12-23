# Webhook Verify for Traefik

Checks that a webhook really came from Meta before the request reaches your application. It works for WhatsApp, Messenger, Instagram and every other Meta app that signs its webhooks, and it also answers the verification request Meta sends when you save the address.

Without this check, anyone who learns the address of your webhook can send it messages that never existed. Tools such as n8n, Node-RED or a small script often skip it, because it needs the exact bytes of the body and the secret of the app. Here Traefik does it once, in front of all of them.

- A request with no signature, a wrong one, or a body that was changed gets `401` and never reaches the application.
- Two keys can be valid at the same time, so you can change the app secret without losing messages.
- A mistake in the settings, such as a missing key, closes the route instead of opening it.
- Only the Go standard library. Tested against Traefik 3.8 and 2.11 in every change.

## Set it up

In the static configuration:

```yaml
experimental:
  plugins:
    webhook:
      moduleName: github.com/arabybot/traefik-webhook-verify
      version: v1.0.0
```

In the dynamic configuration:

```yaml
http:
  routers:
    whatsapp:
      rule: Host(`example.com`) && Path(`/webhook/whatsapp`)
      service: my-app
      middlewares:
        - from-meta

  middlewares:
    from-meta:
      plugin:
        webhook:
          secretFiles:
            - /run/secrets/meta_app_secret
          verifyToken: a-token-you-choose
```

The key is the **App Secret** of your Meta app: *App settings → Basic* in the Meta developer dashboard. Then save the address and the same verify token under *WhatsApp → Configuration*. Meta sends its verification request, and the plugin answers it.

With Docker labels:

```yaml
labels:
  - traefik.http.routers.whatsapp.middlewares=from-meta
  - traefik.http.middlewares.from-meta.plugin.webhook.secretFiles=/run/secrets/meta_app_secret
  - traefik.http.middlewares.from-meta.plugin.webhook.verifyToken=a-token-you-choose
```

In Kubernetes, Traefik can read the key from a Secret in the namespace of the Middleware:

```yaml
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: from-meta
spec:
  plugin:
    webhook:
      secrets:
        - urn:k8s:secret:meta-app:secret
      verifyToken: a-token-you-choose
```

## Settings

| Name | Default | What it does |
|---|---|---|
| `provider` | `meta` | Who sends the webhook: `meta`, or `arabybot` for the order webhooks of an ArabyBot store |
| `secrets` | | Keys the signature may be made with |
| `secretFiles` | | Files that hold one key each, such as Docker secrets. They are read when Traefik loads the configuration |
| `verifyToken` | | Answers Meta's verification request. When it is empty, your application answers |
| `verifyTokenFile` | | A file that holds the verify token |
| `maxBodyBytes` | `3145728` | The largest body, 3 MB, which is also the largest Meta sends |
| `maxAgeSeconds` | `300` | How old a request may be, for senders that sign the time (`arabybot`) |
| `reportOnly` | `false` | Refuses nothing, and writes what would have been refused to Traefik's log |
| `log` | `false` | Writes each refused request to Traefik's log |

Your application gets the header `X-Webhook-Verified: meta` on every request that passed. A value that comes from outside is removed, so the application can trust it.

Start with `reportOnly: true` when the webhook is already in use, watch the log for a day, then remove it.

## Good to know

- The signature covers the raw body. A middleware that changes the body must come after this one.
- GitHub signs its webhooks the same way, with the header `X-Hub-Signature-256`, so the plugin accepts them with your webhook's secret as the key.
- Meta sends a message again when your application does not answer with `200` in time. The plugin checks who sent it, not whether you saw it before: keep the message id to avoid working twice.

## More

- [WhatsApp API for developers](https://arabybot.com/guides/whatsapp-api-webhooks-developers?lang=en): how messages, templates and webhooks fit together.
- [Store webhooks](https://arabybot.com/guides/store-webhooks?lang=en): what `provider: arabybot` checks, with examples in PHP, Node.js and Python.

Made by [ArabyBot](https://arabybot.com/?lang=en), a business messaging platform from Cairo and a Meta Business Partner. This plugin does not need an ArabyBot account and is not made by Meta or Traefik Labs. Questions: support@arabybot.com. Security reports: see [SECURITY.md](SECURITY.md).

MIT licence.
