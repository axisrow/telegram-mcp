"""Fixed GitHub App endpoints for a dedicated app with no repository permissions."""

from urllib.parse import urlencode

import httpx


class GitHubApp:
    def __init__(self, client_id, secret, callback, *, transport=None):
        self.client_id = client_id
        self._secret = secret
        self.callback = callback
        self._transport = transport

    def authorize(self, state, challenge):
        return "https://github.com/login/oauth/authorize?" + urlencode(
            dict(
                client_id=self.client_id,
                redirect_uri=self.callback,
                state=state,
                code_challenge=challenge,
                code_challenge_method="S256",
            )
        )

    def _request(self, method, url, **kwargs):
        with httpx.Client(
            transport=self._transport,
            trust_env=False,
            timeout=10,
            headers={"Accept": "application/json"},
        ) as client:
            return client.request(method, url, **kwargs).raise_for_status()

    def exchange(self, code, verifier):
        response = self._request(
            "POST",
            "https://github.com/login/oauth/access_token",
            data=dict(
                client_id=self.client_id,
                client_secret=self._secret,
                code=code,
                code_verifier=verifier,
                redirect_uri=self.callback,
            ),
        )
        return response.json()["access_token"]

    def identity(self, token):
        data = self._request(
            "GET", "https://api.github.com/user", headers={"Authorization": f"Bearer {token}"}
        ).json()
        return data["id"], data["login"]

    def revoke(self, token):
        response = self._request(
            "DELETE",
            f"https://api.github.com/applications/{self.client_id}/token",
            auth=(self.client_id, self._secret),
            json={"access_token": token},
        )
        if response.status_code != 204:
            raise RuntimeError("Unexpected revocation result")
