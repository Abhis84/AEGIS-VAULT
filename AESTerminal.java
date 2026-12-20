import javax.crypto.*;
import javax.crypto.spec.*;
import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.Base64;

public class AESTerminal {

    // ===== CONSTANTS (MATCH PYTHON CODE) =====
    private static final byte[] MAGIC = "AESGCMv1".getBytes(); // 8 bytes
    private static final int SALT_SIZE = 16;
    private static final int NONCE_SIZE = 12;
    private static final int KEY_LEN = 32; // 256-bit
    private static final int PBKDF2_ITERS = 200000;
    private static final int TAG_LEN = 16; // 128-bit auth tag

    // ===== KEY DERIVATION =====
    private static byte[] deriveKey(char[] password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERS, KEY_LEN * 8);
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return skf.generateSecret(spec).getEncoded();
    }

    // ===== ENCRYPT =====
    private static byte[] encryptBytes(byte[] plaintext, char[] password) throws Exception {
        byte[] salt = SecureRandom.getInstanceStrong().generateSeed(SALT_SIZE);
        byte[] key = deriveKey(password, salt);
        byte[] nonce = SecureRandom.getInstanceStrong().generateSeed(NONCE_SIZE);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), spec);

        byte[] ciphertext = cipher.doFinal(plaintext);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(MAGIC);
        out.write(salt);
        out.write(nonce);
        out.write(ciphertext);
        return out.toByteArray();
    }

    // ===== DECRYPT =====
    private static byte[] decryptBytes(byte[] blob, char[] password) throws Exception {

        int minLen = MAGIC.length + SALT_SIZE + NONCE_SIZE + TAG_LEN;
        if (blob.length < minLen)
            throw new IllegalArgumentException("Input too short or corrupt.");

        if (!Arrays.equals(Arrays.copyOfRange(blob, 0, MAGIC.length), MAGIC))
            throw new IllegalArgumentException("Invalid file format (magic missing).");

        int offset = MAGIC.length;
        byte[] salt = Arrays.copyOfRange(blob, offset, offset + SALT_SIZE);
        offset += SALT_SIZE;

        byte[] nonce = Arrays.copyOfRange(blob, offset, offset + NONCE_SIZE);
        offset += NONCE_SIZE;

        byte[] ciphertext = Arrays.copyOfRange(blob, offset, blob.length);

        byte[] key = deriveKey(password, salt);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), spec);

        return cipher.doFinal(ciphertext);
    }

    // ===== FILE OPS =====
    private static void encryptFile(String in, String out, char[] password) throws Exception {
        byte[] data = Files.readAllBytes(Paths.get(in));
        byte[] enc = encryptBytes(data, password);
        Files.write(Paths.get(out), enc);
        System.out.println("Encrypted " + in + " -> " + out + " (" + enc.length + " bytes)");
    }

    private static void decryptFile(String in, String out, char[] password) throws Exception {
        byte[] blob = Files.readAllBytes(Paths.get(in));
        byte[] dec = decryptBytes(blob, password);
        Files.write(Paths.get(out), dec);
        System.out.println("Decrypted " + in + " -> " + out + " (" + dec.length + " bytes)");
    }

    // ===== TEXT OPS =====
    private static void encryptText(String text, char[] password) throws Exception {
        byte[] blob = encryptBytes(text.getBytes("UTF-8"), password);
        System.out.println(Base64.getEncoder().encodeToString(blob));
    }

    private static void decryptText(String b64, char[] password) throws Exception {
        byte[] blob = Base64.getDecoder().decode(b64);
        byte[] plain = decryptBytes(blob, password);
        System.out.println(new String(plain, "UTF-8"));
    }

    // ===== PASSWORD INPUT =====
    private static char[] getPassword() throws IOException {
        Console c = System.console();
        if (c != null) {
            return c.readPassword("Password: ");
        }
        System.out.print("Password (WARNING: visible): ");
        return new Scanner(System.in).nextLine().toCharArray();
    }

    // ===== MAIN =====
    public static void main(String[] args) {

        if (args.length < 1) {
            System.out.println("Usage:");
            System.out.println(" encrypt-file -i in -o out");
            System.out.println(" decrypt-file -i in -o out");
            System.out.println(" encrypt-text -t text");
            System.out.println(" decrypt-text -t base64");
            return;
        }

        String cmd = args[0];
        Map<String, String> map = new HashMap<>();

        for (int i = 1; i < args.length - 1; i += 2) {
            map.put(args[i], args[i + 1]);
        }

        try {
            char[] password = getPassword();

            switch (cmd) {
                case "encrypt-file":
                    encryptFile(map.get("-i"), map.get("-o"), password);
                    break;

                case "decrypt-file":
                    decryptFile(map.get("-i"), map.get("-o"), password);
                    break;

                case "encrypt-text":
                    encryptText(map.get("-t"), password);
                    break;

                case "decrypt-text":
                    decryptText(map.get("-t"), password);
                    break;

                default:
                    System.out.println("Unknown command.");
            }

        } catch (Exception e) {
            System.err.println("Error: " + e.getMessage());
            System.exit(1);
        }
    }
}
//javac AESTerminal.java
//java AESTerminal encrypt-file -i secret.txt -o secret.txt.enc
//java AESTerminal decrypt-file -i secret.txt.enc -o secret.txt.dec
//java AESTerminal encrypt-text -t "hello world"
//java AESTerminal decrypt-text -t BASE64STRING

