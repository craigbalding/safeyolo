package com.safeyolo.commander;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.os.SystemClock;
import android.util.Base64;

import org.json.JSONObject;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.UUID;

final class DeviceSession {
    private static final int BASE64_FLAGS = Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP;
    final String id;
    final String alias;
    private String bearer;
    private long renewAt;
    private long unlockGeneration = -1;

    DeviceSession(String id, String alias) {
        this.id = id;
        this.alias = alias;
    }

    private static KeyStore keys() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    private String sign(String text) throws Exception {
        KeyStore.PrivateKeyEntry entry = (KeyStore.PrivateKeyEntry) keys().getEntry(alias, null);
        if (entry == null) throw new java.io.IOException("Pair Commander again. The device key is unavailable.");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(entry.getPrivateKey());
        signer.update(text.getBytes(StandardCharsets.UTF_8));
        return Base64.encodeToString(signer.sign(), BASE64_FLAGS);
    }

    static DeviceSession pair(URI admin, String instance, String invite) throws Exception {
        String alias = "safeyolo-commander-" + UUID.randomUUID();
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
        generator.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256).build());
        var pair = generator.generateKeyPair();
        try {
            var point = ((ECPublicKey) pair.getPublic()).getW();
            byte[] publicKey = new byte[65];
            publicKey[0] = 4;
            byte[] x = point.getAffineX().toByteArray(), y = point.getAffineY().toByteArray();
            int xLength = Math.min(32, x.length), yLength = Math.min(32, y.length);
            System.arraycopy(x, x.length - xLength, publicKey, 33 - xLength, xLength);
            System.arraycopy(y, y.length - yLength, publicKey, 65 - yLength, yLength);
            String proof = new DeviceSession("", alias).sign("safeyolo-commander-pair/v1\n" + instance + "\n" + invite);
            JSONObject result = InstanceConnection.request(admin, null, "/admin/commander/pair",
                    new JSONObject().put("instance_id", instance).put("invite", invite)
                            .put("public_key", Base64.encodeToString(publicKey, BASE64_FLAGS))
                            .put("signature", proof));
            String id = result.getString("device_id");
            if (!id.matches("commander-[0-9a-f]{32}"))
                throw new java.io.IOException("SafeYOLO returned an invalid device identity.");
            return new DeviceSession(id, alias);
        } catch (Exception failure) {
            keys().deleteEntry(alias);
            throw failure;
        }
    }

    synchronized String token(URI admin, String instance) throws Exception {
        long generation = DeviceLock.generation();
        if (unlockGeneration != generation) bearer = null;
        if (!DeviceLock.unlocked()) throw new java.io.IOException("Unlock Commander to use this connection.");
        if (bearer != null && SystemClock.elapsedRealtime() < renewAt) return bearer;
        JSONObject identity = new JSONObject().put("instance_id", instance).put("device_id", id);
        String challenge = InstanceConnection.request(admin, null, "/admin/commander/challenge", identity)
                .getString("challenge");
        String proof = sign("safeyolo-commander-session/v1\n" + instance + "\n" + id + "\n" + challenge);
        JSONObject result = InstanceConnection.request(admin, null, "/admin/commander/session",
                identity.put("challenge", challenge).put("signature", proof));
        int duration = result.getInt("expires_in");
        String session = result.getString("session");
        if (duration < 30 || duration > 300 || !session.matches("[A-Za-z0-9_-]{43}"))
            throw new java.io.IOException("SafeYOLO returned an invalid Commander session.");
        renewAt = SystemClock.elapsedRealtime() + (duration - 15) * 1000L;
        if (!DeviceLock.unlocked() || generation != DeviceLock.generation())
            throw new java.io.IOException("Commander locked while opening the session.");
        unlockGeneration = generation;
        bearer = session;
        return bearer;
    }
}
