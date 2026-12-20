import java.util.Base64;

public class CryptoUtil {

    private static final char KEY = 'K';

    public static String encrypt(String data) {
        StringBuilder sb = new StringBuilder();
        for (char c : data.toCharArray()) {
            sb.append((char) (c ^ KEY));
        }

        // Convert to Base64 for safe file storage
        return Base64.getEncoder()
                     .encodeToString(sb.toString().getBytes());
    }

    public static String decrypt(String data) {
        // Decode Base64 first
        byte[] decoded = Base64.getDecoder().decode(data);
        String encrypted = new String(decoded);

        StringBuilder sb = new StringBuilder();
        for (char c : encrypted.toCharArray()) {
            sb.append((char) (c ^ KEY));
        }
        return sb.toString();
    }
}

