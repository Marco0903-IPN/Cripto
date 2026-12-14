import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class AESManager {

    private static final SecureRandom RANDOM = new SecureRandom();

    private static final int ITERACIONES = 600000;
    public static final int LONGITUD_CLAVE_AES = 256;
    private static final int LONGITUD_CLAVE_HMAC = 256;
    public static final int LONGITUD_SALT = 16;
    public static final int LONGITUD_IV = 16;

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

        byte[] iv = new byte[LONGITUD_IV];

        RANDOM.nextBytes(iv);

        return iv;
    }

    // Generar una clave AES aleatoria (128, 192 o 256 bits)
    public static SecretKey generarClaveAleatoria(int tamanoBits) throws Exception {

        if (tamanoBits != 128 && tamanoBits != 192 && tamanoBits != 256) {
            throw new IllegalArgumentException(
                    "Tamano de clave AES no valido (use 128, 192 o 256 bits)."
            );
        }

        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(tamanoBits, RANDOM);
        return keyGen.generateKey();
    }

    public static SecretKey generarClaveAleatoria() throws Exception {
        return generarClaveAleatoria(LONGITUD_CLAVE_AES);
    }

    public static SecretKey construirClaveDesdeBytes(byte[] bytesClave) {

        validarClaveAES(bytesClave);
        return new SecretKeySpec(bytesClave, "AES");
    }

    public static SecretKey construirClaveDesdeHex(String hex) {

        byte[] bytes = parsearHex(hex);
        try {
            return construirClaveDesdeBytes(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public static void validarClaveAES(byte[] bytesClave) {

        if (bytesClave == null) {
            throw new IllegalArgumentException("La clave AES no puede ser nula.");
        }

        int bits = bytesClave.length * 8;
        if (bits != 128 && bits != 192 && bits != 256) {
            throw new IllegalArgumentException(
                    "La clave AES debe medir 16, 24 o 32 bytes (128, 192 o 256 bits). Actual: " + bits + " bits."
            );
        }
    }

    public static void validarClaveAES(SecretKey clave) {

        if (clave == null) {
            throw new IllegalArgumentException("La clave AES no puede ser nula.");
        }

        byte[] encoded = clave.getEncoded();
        if (encoded == null) {
            throw new IllegalArgumentException("No se pudo extraer el material de la clave AES.");
        }

        try {
            validarClaveAES(encoded);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    public static String obtenerResumenClave(SecretKey clave) {

        validarClaveAES(clave);
        byte[] encoded = clave.getEncoded();
        try {
            return "AES-" + (encoded.length * 8) + " bits | Hex: " + formatearHex(encoded);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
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

        validarClaveAES(clave);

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

        validarClaveAES(clave);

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
    public static void validarIV(byte[] iv) {

        if (iv == null || iv.length != LONGITUD_IV) {
            throw new IllegalArgumentException(
                "Se necesita un IV de 16 bytes."
            );
        }
    }

    public static String formatearHex(byte[] datos) {

        if (datos == null || datos.length == 0) {
            return "-";
        }

        return HexFormat.of().withUpperCase().formatHex(datos);
    }

    public static byte[] parsearHex(String hex) {

        if (hex == null || hex.isBlank()) {
            throw new IllegalArgumentException("La cadena hexadecimal no puede estar vacia.");
        }

        String limpio = hex.replaceAll("\\s+", "");
        if (limpio.length() % 2 != 0) {
            throw new IllegalArgumentException("La cadena hexadecimal debe tener longitud par.");
        }

        return HexFormat.of().parseHex(limpio);
    }
}
