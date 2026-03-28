#!/usr/bin/env python3
"""OAuth 2.0 PKCE (Proof Key for Code Exchange) helper."""
import hashlib,base64,secrets,urllib.parse
def generate_verifier(length=43):
    return secrets.token_urlsafe(length)[:length]
def generate_challenge(verifier):
    digest=hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
def auth_url(base_url,client_id,redirect_uri,scope,state=None,challenge=None):
    params={"response_type":"code","client_id":client_id,"redirect_uri":redirect_uri,"scope":scope}
    if state: params["state"]=state
    if challenge: params["code_challenge"]=challenge;params["code_challenge_method"]="S256"
    return f"{base_url}?{urllib.parse.urlencode(params)}"
def token_request_body(client_id,code,redirect_uri,verifier):
    return urllib.parse.urlencode({"grant_type":"authorization_code","client_id":client_id,
        "code":code,"redirect_uri":redirect_uri,"code_verifier":verifier})
if __name__=="__main__":
    verifier=generate_verifier();challenge=generate_challenge(verifier)
    print(f"Verifier: {verifier}")
    print(f"Challenge: {challenge}")
    url=auth_url("https://auth.example.com/authorize","my-client","http://localhost:8080/callback","openid profile",state="abc123",challenge=challenge)
    print(f"Auth URL: {url[:80]}...")
    body=token_request_body("my-client","AUTH_CODE","http://localhost:8080/callback",verifier)
    assert "code_verifier=" in body
    print("OAuth PKCE OK")
