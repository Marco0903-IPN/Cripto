
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class AESManager {

    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int ITERACIONES = 600000;
    private static final int LONGITUD_CLAVE = 256;
    private static final int LONGITUD_SALT = 16;

    // Generar una salt aleatoria
    public static byte[] generarSalt() {

        byte[] salt = new byte[LONGITUD_SALT];

        RANDOM.nextBytes(salt);

        return salt;
    }

    // Generar un IV aleatorio
    public static byte[] generarIV() {

        byte[] iv = new byte[16];

        RANDOM.nextBytes(iv);

        return iv;
    }

    // Derivar una clave AES a partir de una contraseña
    public static SecretKey generarClave(
            char[] contraseña,
            byte[] salt) throws Exception {

        if (contraseña == null || contraseña.length == 0) {
            throw new IllegalArgumentException(
                "La contraseña no puede estar vacia."
            );
        }

        if (salt == null || salt.length != LONGITUD_SALT) {
            throw new IllegalArgumentException(
                "La salt debe tener 16 bytes."
            );
        }

        PBEKeySpec especificacion = new PBEKeySpec(
            contraseña,
            salt,
            ITERACIONES,
            LONGITUD_CLAVE
        );

        try {

            SecretKeyFactory fabrica =
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

            byte[] claveBytes = fabrica
                .generateSecret(especificacion)
                .getEncoded();

            try {
                return new SecretKeySpec(claveBytes, "AES");
            } finally {
                Arrays.fill(claveBytes, (byte) 0);
            }

        } finally {
            especificacion.clearPassword();
        }
    }

    // Obtener la transformacion AES
    private static String obtenerTransformacion(String modo) {

        switch (modo.toUpperCase()) {

            case "ECB":
                return "AES/ECB/PKCS5Padding";

            case "CBC":
                return "AES/CBC/PKCS5Padding";

            case "CFB":
                return "AES/CFB8/NoPadding";

            default:
                throw new IllegalArgumentException(
                    "Modo no valido: " + modo
                );
        }
    }

    // Cifrar datos
    public static byte[] cifrar(
            byte[] datos,
            SecretKey clave,
            String modo,
            byte[] iv) throws Exception {

        Cipher cipher = Cipher.getInstance(
            obtenerTransformacion(modo)
        );

        if (modo.equalsIgnoreCase("ECB")) {

            cipher.init(Cipher.ENCRYPT_MODE, clave);

        } else {

            validarIV(iv);

            cipher.init(
                Cipher.ENCRYPT_MODE,
                clave,
                new IvParameterSpec(iv)
            );
        }

        return cipher.doFinal(datos);
    }

    // Descifrar datos
    public static byte[] descifrar(
            byte[] datosCifrados,
            SecretKey clave,
            String modo,
            byte[] iv) throws Exception {

        Cipher cipher = Cipher.getInstance(
            obtenerTransformacion(modo)
        );

        if (modo.equalsIgnoreCase("ECB")) {

            cipher.init(Cipher.DECRYPT_MODE, clave);

        } else {

            validarIV(iv);

            cipher.init(
                Cipher.DECRYPT_MODE,
                clave,
                new IvParameterSpec(iv)
            );
        }

        return cipher.doFinal(datosCifrados);
    }

    // Validar el IV
    private static void validarIV(byte[] iv) {

        if (iv == null || iv.length != 16) {
            throw new IllegalArgumentException(
                "Se necesita un IV de 16 bytes."
            );
        }
    }
}
