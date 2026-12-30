import test from 'node:test';
import assert from 'node:assert/strict';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import AdminForthAdapterGoogleOauth2 from '../dist/index.js';

const { publicKey, privateKey } = await generateKeyPair('RS256');
const google = {
  'https://www.googleapis.com/oauth2/v3/certs': { keys: [await exportJWK(publicKey)] },
};
globalThis.fetch = async (url) => Response.json(google[url]);

// what the adapter returns when Google answers with these claims of the ID token and this userinfo
async function signIn(useOpenIdConnect, claims, userinfo) {
  const idToken = await new SignJWT({ sub: 'google-1', email: 'admin@corp.com', ...claims })
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuer('https://accounts.google.com')
    .setAudience('client-id')
    .sign(privateKey);
  google['https://oauth2.googleapis.com/token'] = { access_token: 'access-token', id_token: idToken };
  google['https://www.googleapis.com/oauth2/v2/userinfo'] = { id: 'google-1', email: 'admin@corp.com', ...userinfo };
  const adapter = new AdminForthAdapterGoogleOauth2({ clientID: 'client-id', clientSecret: 'client-secret', useOpenIdConnect });
  const { subject, email } = await adapter.getTokenFromCode('code', 'https://admin.example.com/oauth/callback');
  return { subject, email };
}

const verified = { subject: 'google-1', email: 'admin@corp.com' };
const withoutEmail = { subject: 'google-1', email: undefined };

test('ID token: a verified email is returned', async () => {
  assert.deepEqual(await signIn(true, { email_verified: true }, {}), verified);
});

test('ID token: an email that is not verified is left out, whatever userinfo says about it', async () => {
  assert.deepEqual(await signIn(true, { email_verified: false }, { verified_email: true }), withoutEmail);
});

test('ID token: an email without the verified flag is left out', async () => {
  assert.deepEqual(await signIn(true, {}, { verified_email: true }), withoutEmail);
});

test('userinfo: a verified email is returned', async () => {
  assert.deepEqual(await signIn(false, {}, { verified_email: true }), verified);
});

test('userinfo: an email that is not verified is left out', async () => {
  assert.deepEqual(await signIn(false, {}, { verified_email: false }), withoutEmail);
});

test('userinfo: an email without the flag is verified, true is its default value in the Google API', async () => {
  assert.deepEqual(await signIn(false, {}, {}), verified);
});
