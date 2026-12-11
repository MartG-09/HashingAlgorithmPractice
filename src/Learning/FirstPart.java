package Learning;

import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Base64;

public class FirstPart {

    public static void main(String[] args) throws NoSuchAlgorithmException  , InvalidKeySpecException {
        String password = "myPassword";

        byte[] salt =  new byte[16];

        SecureRandom secureRandom = new SecureRandom();
        secureRandom.nextBytes(salt);

        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 65536, 256);

        SecretKeyFactory secretKeyFactory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

        SecretKey secretKey = secretKeyFactory.generateSecret(spec);

        byte[] derivedKey = secretKey.getEncoded();

        System.out.println(Arrays.toString(derivedKey));

        Base64.Encoder encoder = Base64.getEncoder();

        String encoded = encoder.encodeToString(derivedKey);
        System.out.println(encoded);

        Base64.Decoder decoder = Base64.getDecoder();
        byte[] decoded = decoder.decode(encoded);

        System.out.println(Arrays.toString(decoded));

        spec.clearPassword();
    }
}
