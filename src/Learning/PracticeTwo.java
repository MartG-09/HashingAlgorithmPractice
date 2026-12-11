package Learning;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Base64;

public class PracticeTwo {

    public static void main(String[] args) throws NoSuchAlgorithmException , InvalidKeySpecException {

        String password = "Monnie";

        byte[] salt = new byte[16];

        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(salt);

        System.out.println(Arrays.toString(salt));
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 600_000, 256);

        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecretKey key = factory.generateSecret(spec);

        byte[] derivedKey = key.getEncoded();
        System.out.println(Arrays.toString(derivedKey));

        Base64.Encoder encoder = Base64.getEncoder();
        String encoded = encoder.encodeToString(derivedKey);

        System.out.println(encoded);

        Base64.Decoder decoder = Base64.getDecoder();
        byte[] decoded = decoder.decode(encoded);

        System.out.println(Arrays.toString(decoded));

    }
}