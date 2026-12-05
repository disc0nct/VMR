// Device result-key enrollment and the rotation acknowledgement.
import { Router } from 'express';
import { registerDeviceResultKey } from '../../lib/command-store.js';
import { verifyResultKeyChallenge, issueResultKeyChallenge } from '../../lib/result-proof.js';
import { asyncHandler } from '../../middleware/async-handler.js';
import { acceptEstPinPresentation } from './est-pin.js';

export const resultKeyRouter = Router();

async function resultKeyChallenge(req: any, res: any): Promise<void> {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as any;
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
  if (!deviceId) return res.status(400).json({ error: 'deviceId required', code: 'VALIDATION' });
  const { isDbAvailable, prisma } = await import('../../lib/prisma.js');
  if (!(await isDbAvailable())) {
    return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
  }
  const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { id: true, tenantId: true, certFingerprint: true } });
  if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  const presented = String(req.headers['x-vmr-cert-fingerprint'] || '').trim();
  const verdict = await acceptEstPinPresentation({ deviceId: dev.id, storedPin: dev.certFingerprint, presentedPin: presented });
  if (!verdict.ok) {
    // An unreadable claim set is not the same answer as a wrong pin: a device
    // retrying on 503 will be answered, a device guessing on 401 will not.
    if (verdict.state === 'unavailable') {
      return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
    }
    return res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'RESULT_KEY_UNAUTHORIZED' });
  }
  const { getEnrollSecret } = await import('../../lib/vault.js');
  return res.json({
    deviceId: dev.id,
    // AG-029: the challenge is bound to the pin the request actually proved,
    // which is the promoted one when a pending transition just committed.
    challenge: issueResultKeyChallenge({ deviceId: dev.id, tenantId: String(dev.tenantId), secret: getEnrollSecret() }),
    pinTransition: verdict.state,
  });
}

async function registerResultKey(req: any, res: any): Promise<void> {
  const body = (req.body && typeof req.body === 'object' ? req.body : {}) as any;
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId.trim() : '';
  const challenge = typeof body.challenge === 'string' ? body.challenge : '';
  if (!deviceId || !challenge) {
    return res.status(400).json({ error: 'deviceId and challenge required', code: 'VALIDATION' });
  }
  const { isDbAvailable, prisma } = await import('../../lib/prisma.js');
  if (!(await isDbAvailable())) {
    return res.status(503).json({ error: 'Database unavailable — retry shortly', code: 'DB_UNAVAILABLE' });
  }
  const dev: any = await prisma.device.findUnique({ where: { id: deviceId }, select: { id: true, tenantId: true, certFingerprint: true } });
  if (!dev) return res.status(404).json({ error: 'Not found', code: 'NOT_FOUND' });
  // Device identity: the presented pin must equal the enrolled pin. This route
  // is mounted under /agent/*, which the global gate lets through pre-auth, so
  // the check is enforced here - fail closed, no JWT fallback: a result key is
  // a device credential, not an operator action.
  const presented = String(req.headers['x-vmr-cert-fingerprint'] || '').trim().toLowerCase();
  const stored = String(dev.certFingerprint || '').trim().toLowerCase();
  if (!stored || !presented || presented !== stored) {
    return res.status(401).json({ error: 'Invalid or missing client cert fingerprint', code: 'RESULT_KEY_UNAUTHORIZED' });
  }
  const { getEnrollSecret } = await import('../../lib/vault.js');
  const bound = verifyResultKeyChallenge({ challenge, secret: getEnrollSecret() });
  if (!bound || bound.deviceId !== dev.id || String(bound.tenantId) !== String(dev.tenantId)) {
    return res.status(401).json({ error: 'Result-key challenge is invalid or bound to another device', code: 'RESULT_KEY_UNAUTHORIZED' });
  }
  try {
    const registered = await registerDeviceResultKey({
      deviceId: dev.id,
      tenantId: String(dev.tenantId),
      // The proof was signed over the challenge string the device held, which is
      // the same token it just presented - and `verifyResultKeyChallenge` above
      // proved that token is bound to this device and tenant. There is no second
      // `challenge` body field to disagree with.
      challenge,
      resultKeyId: String(body.resultKeyId || ''),
      resultPublicKeyB64: String(body.resultPublicKeyB64 || ''),
      resultKeyProof: String(body.resultKeyProof || ''),
    });
    return res.json({ deviceId: dev.id, resultKeyId: registered.keyId, resultKeyFingerprint: registered.fingerprint });
  } catch (e: any) {
    const code = String(e?.code || 'RESULT_KEY_PROOF_INVALID');
    const isProofRejection = code === 'RESULT_ENROLLMENT_PROOF_INVALID' || code === 'RESULT_ENROLLMENT_PROOF_KEY';
    // A result key bound to ANOTHER device is not a transient storage failure:
    // answering 503 DB_UNAVAILABLE made a cloned host retry forever. It is a
    // 409 the agent must act on by generating its own key, and the message
    // names the holder so an operator can tell a clone from a copied file.
    if (code === 'RESULT_KEY_ALREADY_BOUND') {
      console.warn('[agent] result key refused - bound to another device', String(e?.message || e).slice(0, 300));
      return res.status(409).json({
        error: String(e?.message || 'result key is already bound to another device'),
        code: 'RESULT_KEY_ALREADY_BOUND',
      });
    }
    if (!isProofRejection) {
      // Never echo an internal failure to the device: log it server-side and
      // answer with a stable code so the agent can retry rather than parse prose.
      console.warn('[agent] result key registration failed', code, String(e?.message || e).slice(0, 300));
    }
    return res.status(isProofRejection ? 400 : 503).json({ error: isProofRejection ? String(e?.message || 'result key proof rejected') : 'Result key could not be stored — retry shortly', code: isProofRejection ? 'RESULT_KEY_PROOF_INVALID' : 'DB_UNAVAILABLE' });
  }
}

resultKeyRouter.post('/result-key/challenge', asyncHandler(resultKeyChallenge));
resultKeyRouter.post('/result-key', asyncHandler(registerResultKey));
