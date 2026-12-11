package Learning;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

public class Password {

    private static final int SALT_LENGTH = 16;
    private static final int ITERATIONS = 600_000;
    private static final int KEY_LENGTH = 256;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private static byte[] derived(
            char[] password,
            byte[] salt ,
            int iterations,
            int keyLength
    ) throws GeneralSecurityException {

        byte[] derivedKey;

        PBEKeySpec spec = new PBEKeySpec(
                password,
                salt,
                iterations,
                keyLength
        );

        try {

            SecretKeyFactory factory
                    = SecretKeyFactory.getInstance(
                    "PBKDF2WithHmacSHA256"
            );

            derivedKey = factory.generateSecret(spec).getEncoded();

            return derivedKey;

        }

        finally {
            spec.clearPassword();
        }
    }



    public static String passwordHash(
            char[] password
    ) throws GeneralSecurityException {

        byte[] derived = null;
        PBEKeySpec spec = null;
        byte[] salt = new byte[SALT_LENGTH];

        try {
            SECURE_RANDOM.nextBytes(salt);
            derived = derived(
                    password ,
                    salt,
                    ITERATIONS,
                    KEY_LENGTH
            );

            return Base64.getEncoder().encodeToString(derived)
                    + ":" + ITERATIONS
                    + ":" + Base64.getEncoder().encodeToString(salt);
        }

        finally {

            if (derived != null) {
                Arrays.fill(salt, (byte)0);
            }

            Arrays.fill(salt, (byte)0);
            Arrays.fill(password , '\0');

            if (spec != null) {
                spec.clearPassword();
            }

        }
    }

    public static boolean verifyPassword(
            char[] password,
            String storedPassword
    )  throws GeneralSecurityException {

        try {

        }
    }
}
