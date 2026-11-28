import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class AESManager {

    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int ITERACIONES = 600000;
    private static final int LONGITUD_CLAVE_AES = 256;
    private static final int LONGITUD_CLAVE_HMAC = 256;
    private static final int LONGITUD_SALT = 16;

    // Estructura para almacenar las dos claves
    public static class Claves {

        public final SecretKey claveAES;
        public final SecretKey claveHMAC;

        public Claves(SecretKey claveAES, SecretKey claveHMAC) {
            this.claveAES = claveAES;
            this.claveHMAC = claveHMAC;
        }
    }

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

    // Derivar dos claves a partir de una contraseña
    public static Claves generarClaves(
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

        // Se derivan 512 bits en total
        int longitudTotal = LONGITUD_CLAVE_AES
                         + LONGITUD_CLAVE_HMAC;

        PBEKeySpec especificacion = new PBEKeySpec(
            contraseña,
            salt,
            ITERACIONES,
            longitudTotal
        );

        byte[] clavesDerivadas = null;

        try {

            SecretKeyFactory fabrica =
                SecretKeyFactory.getInstance(
                    "PBKDF2WithHmacSHA256"
                );

            clavesDerivadas = fabrica
                .generateSecret(especificacion)
                .getEncoded();

            // Separar los primeros 32 bytes para AES
            byte[] bytesAES = Arrays.copyOfRange(
                clavesDerivadas,
                0,
                32
            );

            // Separar los siguientes 32 bytes para HMAC
            byte[] bytesHMAC = Arrays.copyOfRange(
                clavesDerivadas,
                32,
                64
            );

            try {

                SecretKey claveAES =
                    new SecretKeySpec(bytesAES, "AES");

                SecretKey claveHMAC =
                    new SecretKeySpec(bytesHMAC, "HmacSHA256");

                return new Claves(claveAES, claveHMAC);

            } finally {

                Arrays.fill(bytesAES, (byte) 0);
                Arrays.fill(bytesHMAC, (byte) 0);

            }

        } finally {

            especificacion.clearPassword();

            if (clavesDerivadas != null) {
                Arrays.fill(clavesDerivadas, (byte) 0);
            }

        }
    }

    // Metodo compatible con las pruebas anteriores
    public static SecretKey generarClave(
            char[] contraseña,
            byte[] salt) throws Exception {

        return generarClaves(contraseña, salt).claveAES;
    }

    // Calcular la etiqueta HMAC-SHA-256
    public static byte[] generarHMAC(
            byte[] datos,
            SecretKey claveHMAC) throws Exception {

        if (datos == null || claveHMAC == null) {
            throw new IllegalArgumentException(
                "Los datos y la clave HMAC son necesarios."
            );
        }

        Mac mac = Mac.getInstance("HmacSHA256");

        mac.init(claveHMAC);

        return mac.doFinal(datos);
    }

    // Verificar la etiqueta HMAC
    public static boolean verificarHMAC(
            byte[] datos,
            SecretKey claveHMAC,
            byte[] hmacRecibido) throws Exception {

        if (hmacRecibido == null) {
            return false;
        }

        byte[] hmacCalculado = generarHMAC(
            datos,
            claveHMAC
        );

        return MessageDigest.isEqual(
            hmacCalculado,
            hmacRecibido
        );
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