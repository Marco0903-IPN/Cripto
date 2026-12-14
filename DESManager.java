import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESKeySpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class DESManager {

    private static final int ITERACIONES = 600000;
    public static final int LONGITUD_SALT = 16;
    public static final int LONGITUD_IV = 8;
    public static final int LONGITUD_CLAVE_BYTES = 8;
    private static final int LONGITUD_CLAVE_DES = 64;
    private static final int LONGITUD_CLAVE_HMAC = 256;

    private static final SecureRandom RANDOM = new SecureRandom();

    // Contenedor para almacenar las dos claves derivadas.
    public static class Claves {

        public final SecretKey claveDES;
        public final SecretKey claveHMAC;

        public Claves(SecretKey claveDES, SecretKey claveHMAC) {
            this.claveDES = claveDES;
            this.claveHMAC = claveHMAC;
        }
    }

    // Genera un salt aleatorio de 16 bytes.
    public static byte[] generarSalt() {

        byte[] salt = new byte[LONGITUD_SALT];

        RANDOM.nextBytes(salt);

        return salt;
    }

    // Genera un IV de 8 bytes para DES.
    public static byte[] generarIV() {

        byte[] iv = new byte[LONGITUD_IV];

        RANDOM.nextBytes(iv);

        return iv;
    }

    // Genera una clave DES aleatoria de 64 bits (56 efectivos) verificando que no sea debil ni semi-debil.
    public static SecretKey generarClaveAleatoria() throws Exception {

        byte[] bytes = new byte[LONGITUD_CLAVE_BYTES];

        try {
            while (true) {
                RANDOM.nextBytes(bytes);
                if (!DESKeySpec.isWeak(bytes, 0) && !DESKeySpec.isSemiWeak(bytes, 0)) {
                    return construirClaveDesdeBytes(bytes);
                }
            }
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    // Construye y valida una clave DES desde 8 bytes.
    public static SecretKey construirClaveDesdeBytes(byte[] bytesClave) throws Exception {

        validarClaveDES(bytesClave);

        DESKeySpec especificacionDES = new DESKeySpec(bytesClave);
        SecretKeyFactory fabricaDES = SecretKeyFactory.getInstance("DES");
        return fabricaDES.generateSecret(especificacionDES);
    }

    // Construye y valida una clave DES desde una cadena hexadecimal de 16 caracteres.
    public static SecretKey construirClaveDesdeHex(String hex) throws Exception {

        byte[] bytes = parsearHex(hex);
        try {
            return construirClaveDesdeBytes(bytes);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    // Valida longitud (8 bytes) y rechaza claves debiles y semi-debiles mediante DESKeySpec.
    public static void validarClaveDES(byte[] bytesClave) throws Exception {

        if (bytesClave == null || bytesClave.length != LONGITUD_CLAVE_BYTES) {
            throw new IllegalArgumentException(
                    "La clave DES debe tener exactamente 8 bytes (64 bits / 56 efectivos)."
            );
        }

        if (DESKeySpec.isWeak(bytesClave, 0)) {
            throw new IllegalArgumentException(
                    "Clave DES rechazada: es una clave DEBIL conocida (DESKeySpec.isWeak)."
            );
        }

        if (DESKeySpec.isSemiWeak(bytesClave, 0)) {
            throw new IllegalArgumentException(
                    "Clave DES rechazada: es una clave SEMI-DEBIL conocida (DESKeySpec.isSemiWeak)."
            );
        }
    }

    public static void validarClaveDES(SecretKey clave) throws Exception {

        if (clave == null) {
            throw new IllegalArgumentException("La clave DES no puede ser nula.");
        }

        byte[] encoded = clave.getEncoded();
        if (encoded == null) {
            throw new IllegalArgumentException("No se pudo extraer el material de la clave DES.");
        }

        try {
            validarClaveDES(encoded);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    public static String obtenerResumenClave(SecretKey clave) throws Exception {

        validarClaveDES(clave);
        byte[] encoded = clave.getEncoded();
        try {
            return "DES 64 bits (56 efectivos) | No debil / No semi-debil | Hex: " + formatearHex(encoded);
        } finally {
            Arrays.fill(encoded, (byte) 0);
        }
    }

    // Deriva las claves DES y HMAC desde una contraseña.
    public static Claves generarClaves(
            char[] contraseña,
            byte[] salt
    ) throws Exception {

        if (contraseña == null || contraseña.length == 0) {
            throw new IllegalArgumentException(
                    "La contraseña no puede estar vacía."
            );
        }

        if (salt == null || salt.length != LONGITUD_SALT) {
            throw new IllegalArgumentException(
                    "El salt debe tener 16 bytes."
            );
        }

        PBEKeySpec especificacion = new PBEKeySpec(
                contraseña,
                salt,
                ITERACIONES,
                LONGITUD_CLAVE_DES + LONGITUD_CLAVE_HMAC
        );

        byte[] bytesClave = null;
        byte[] bytesDES = null;
        byte[] bytesHMAC = null;

        try {

            SecretKeyFactory fabrica =
                    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");

            bytesClave = fabrica.generateSecret(especificacion).getEncoded();

            // Separar los primeros 8 bytes para DES.
            bytesDES = Arrays.copyOfRange(bytesClave, 0, 8);

            // Validar que la clave derivada no sea debil ni semi-debil.
            validarClaveDES(bytesDES);

            // Separar los siguientes 32 bytes para HMAC.
            bytesHMAC = Arrays.copyOfRange(bytesClave, 8, 40);

            // Crear la clave DES.
            DESKeySpec especificacionDES =
                    new DESKeySpec(bytesDES);

            SecretKeyFactory fabricaDES =
                    SecretKeyFactory.getInstance("DES");

            SecretKey claveDES =
                    fabricaDES.generateSecret(especificacionDES);

            // Crear la clave HMAC-SHA-256.
            SecretKey claveHMAC = new SecretKeySpec(
                    bytesHMAC,
                    "HmacSHA256"
            );

            return new Claves(claveDES, claveHMAC);

        } finally {

            especificacion.clearPassword();

            if (bytesClave != null) {
                Arrays.fill(bytesClave, (byte) 0);
            }

            if (bytesDES != null) {
                Arrays.fill(bytesDES, (byte) 0);
            }

            if (bytesHMAC != null) {
                Arrays.fill(bytesHMAC, (byte) 0);
            }
        }
    }

    // Método compatible con el código anterior.
    public static SecretKey generarClave(
            char[] contraseña,
            byte[] salt
    ) throws Exception {

        return generarClaves(contraseña, salt).claveDES;
    }

    // Genera el HMAC-SHA-256.
    public static byte[] generarHMAC(
            byte[] datos,
            SecretKey claveHMAC
    ) throws Exception {

        Mac mac = Mac.getInstance("HmacSHA256");

        mac.init(claveHMAC);

        return mac.doFinal(datos);
    }

    // Verifica la autenticidad del contenido.
    public static boolean verificarHMAC(
            byte[] datos,
            SecretKey claveHMAC,
            byte[] hmacRecibido
    ) throws Exception {

        if (hmacRecibido == null) {
            return false;
        }

        byte[] hmacCalculado = generarHMAC(datos, claveHMAC);

        return java.security.MessageDigest.isEqual(
                hmacCalculado,
                hmacRecibido
        );
    }

    // Cifra los datos utilizando DES.
    public static byte[] cifrar(
            byte[] datos,
            SecretKey clave,
            String modo,
            byte[] iv
    ) throws Exception {

        return procesar(
                datos,
                clave,
                modo,
                iv,
                Cipher.ENCRYPT_MODE
        );
    }

    // Descifra los datos utilizando DES.
    public static byte[] descifrar(
            byte[] datos,
            SecretKey clave,
            String modo,
            byte[] iv
    ) throws Exception {

        return procesar(
                datos,
                clave,
                modo,
                iv,
                Cipher.DECRYPT_MODE
        );
    }

    // Método central para cifrar o descifrar.
    private static byte[] procesar(
            byte[] datos,
            SecretKey clave,
            String modo,
            byte[] iv,
            int operacion
    ) throws Exception {

        if (datos == null || clave == null) {
            throw new IllegalArgumentException(
                    "Los datos y la clave son obligatorios."
            );
        }

        validarClaveDES(clave);

        if (modo == null) {
            throw new IllegalArgumentException(
                    "El modo de cifrado es obligatorio."
            );
        }

        String transformacion;

        switch (modo.toUpperCase()) {

            case "ECB":
                transformacion = "DES/ECB/PKCS5Padding";
                break;

            case "CBC":
                transformacion = "DES/CBC/PKCS5Padding";
                validarIV(iv);
                break;

            case "CFB":
                transformacion = "DES/CFB8/NoPadding";
                validarIV(iv);
                break;

            default:
                throw new IllegalArgumentException(
                        "Modo DES no válido: " + modo
                );
        }

        Cipher cipher = Cipher.getInstance(transformacion);

        if ("ECB".equalsIgnoreCase(modo)) {

            cipher.init(operacion, clave);

        } else {

            cipher.init(
                    operacion,
                    clave,
                    new IvParameterSpec(iv)
            );
        }

        return cipher.doFinal(datos);
    }

    // Comprueba que el IV tenga exactamente 8 bytes.
    public static void validarIV(byte[] iv) {

        if (iv == null || iv.length != LONGITUD_IV) {
            throw new IllegalArgumentException(
                    "DES requiere un IV de 8 bytes para CBC y CFB."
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
