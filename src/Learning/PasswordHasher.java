
package Learning;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;

import java.util.Arrays;
import java.util.Base64;

public class PasswordHasher {

    private static final int SALT_LENGTH = 16;
    private static final int ITERATIONS = 600_000;
    private static final int KEY_LENGTH = 256;

    private static final String ALGORITHM =
            "PBKDF2WithHmacSHA256";

    private static final SecureRandom SECURE_RANDOM =
            new SecureRandom();


    // Generate a password hash
    public static String hashPassword(char[] password)
            throws GeneralSecurityException {

        byte[] salt = new byte[SALT_LENGTH];

        PBEKeySpec spec = null;
        byte[] derivedKey = null;

        try {
            SECURE_RANDOM.nextBytes(salt);

            derivedKey = deriveKey(
                    password,
                    salt,
                    ITERATIONS,
                    KEY_LENGTH
            );

            String encodedSalt =
                    Base64.getEncoder().encodeToString(salt);

            String encodedKey =
                    Base64.getEncoder().encodeToString(derivedKey);

            return ITERATIONS + ":" + encodedSalt + ":" + encodedKey;

        } finally {
            if (spec != null) {
                spec.clearPassword();
            }

            Arrays.fill(password, '\0');
            Arrays.fill(salt, (byte) 0);

            if (derivedKey != null) {
                Arrays.fill(derivedKey, (byte) 0);
            }
        }
    }


    // Generate a derived key using PBKDF2
    private static byte[] deriveKey(
            char[] password,
            byte[] salt,
            int iterations,
            int keyLength
    ) throws GeneralSecurityException {

        PBEKeySpec spec = new PBEKeySpec(
                password,
                salt,
                iterations,
                keyLength
        );

        try {
            SecretKeyFactory factory =
                    SecretKeyFactory.getInstance(ALGORITHM);

            SecretKey secretKey = factory.generateSecret(spec);

            return secretKey.getEncoded();

        } finally {
            spec.clearPassword();
        }
    }


    // Verify a password during login
    public static boolean verifyPassword(
            char[] enteredPassword,
            String storedPassword
    ) throws GeneralSecurityException {

        byte[] salt = null;
        byte[] storedKey = null;
        byte[] enteredKey = null;

        try {
            String[] parts = storedPassword.split(":", -1);

            if (parts.length != 3) {
                return false;
            }

            int iterations = Integer.parseInt(parts[0]);

            if (iterations < 1 || iterations > ITERATIONS) {
                return false;
            }

            salt = Base64.getDecoder().decode(parts[1]);
            storedKey = Base64.getDecoder().decode(parts[2]);

            if (salt.length != SALT_LENGTH ||
                    storedKey.length != KEY_LENGTH / 8) {
                return false;
            }

            enteredKey = deriveKey(
                    enteredPassword,
                    salt,
                    iterations,
                    storedKey.length * 8
            );

            return MessageDigest.isEqual(storedKey, enteredKey);

        } catch (IllegalArgumentException e) {
            return false;

        } finally {
            Arrays.fill(enteredPassword, '\0');

            if (salt != null) {
                Arrays.fill(salt, (byte) 0);
            }

            if (storedKey != null) {
                Arrays.fill(storedKey, (byte) 0);
            }

            if (enteredKey != null) {
                Arrays.fill(enteredKey, (byte) 0);
            }
        }
    }
}
