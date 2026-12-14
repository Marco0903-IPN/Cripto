import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.SecretKey;

public class CryptoFileManager {

    private static final String MAGIC = "ICRYPT01";
    private static final int VERSION = 2;
    private static final int VERSION_RSA = 3;

    private static final int MAX_SALT = 64;
    private static final int MAX_DATA = 150_000_000;
    private static final int LONGITUD_VERIFICACION = 32; // 32 bytes tanto para HmacSHA256 como para SHA-256

    /*
     * MÉTODO 1:
     * COMPATIBILIDAD CON LA VERSIÓN ANTERIOR.
     * Si no se indica algoritmo, se utiliza AES.
     */
    public static void guardarArchivo(
            File destino,
            String modo,
            int ancho,
            int alto,
            byte[] salt,
            byte[] iv,
            byte[] datosCifrados,
            SecretKey claveHMAC
    ) throws Exception {

        guardarArchivo(
            destino,
            "AES",
            modo,
            ancho,
            alto,
            salt,
            iv,
            datosCifrados,
            claveHMAC
        );
    }

    /*
     * MÉTODO 2:
     * GUARDA ARCHIVOS UTILIZANDO AES, DES O HILL CON HMAC-SHA-256.
     */
    public static void guardarArchivo(
            File destino,
            String algoritmo,
            String modo,
            int ancho,
            int alto,
            byte[] salt,
            byte[] iv,
            byte[] datosCifrados,
            SecretKey claveHMAC
    ) throws Exception {

        validarDatos(
            algoritmo,
            modo,
            ancho,
            alto,
            salt,
            iv,
            datosCifrados,
            claveHMAC
        );

        byte[] contenido = construirContenido(
            algoritmo,
            modo,
            ancho,
            alto,
            salt,
            iv,
            datosCifrados
        );

        // HMAC-SHA-256 para comprobar autenticidad e integridad.
        byte[] hmac = AESManager.generarHMAC(
            contenido,
            claveHMAC
        );

        try (FileOutputStream salida = new FileOutputStream(destino)) {
            salida.write(contenido);
            salida.write(hmac);
        }
    }

    /*
     * MÉTODO 3:
     * GUARDAR ARCHIVO RSA CON CHECKSUM SHA-256 (hashIntegridad).
     */
    public static void guardarArchivoRSA(
            File destino,
            int ancho,
            int alto,
            byte[] datosCifrados
    ) throws Exception {

        if (destino == null ||
                ancho <= 0 ||
                alto <= 0 ||
                datosCifrados == null ||
                datosCifrados.length == 0 ||
                datosCifrados.length > MAX_DATA) {

            throw new IllegalArgumentException(
                    "Datos RSA no validos."
            );
        }

        ByteArrayOutputStream buffer =
                new ByteArrayOutputStream();

        try (DataOutputStream salida =
                new DataOutputStream(buffer)) {

            salida.write(MAGIC.getBytes(StandardCharsets.UTF_8));

            salida.writeInt(VERSION_RSA);

            salida.writeUTF("RSA");
            salida.writeUTF("DIRECTO");

            salida.writeInt(ancho);
            salida.writeInt(alto);

            // RSA no utiliza salt.
            salida.writeInt(0);

            // RSA no utiliza IV.
            salida.writeInt(0);

            // Datos cifrados.
            salida.writeInt(datosCifrados.length);
            salida.write(datosCifrados);
        }

        byte[] contenido = buffer.toByteArray();

        // Calcular checksum SHA-256 del contenido.
        byte[] hashIntegridad = MessageDigest
                .getInstance("SHA-256")
                .digest(contenido);

        // Guardar contenido y checksum SHA-256.
        try (FileOutputStream salida =
                new FileOutputStream(destino)) {

            salida.write(contenido);
            salida.write(hashIntegridad);
        }
    }

    /*
     * CONSTRUYE EL CONTENIDO DEL ARCHIVO.
     */
    private static byte[] construirContenido(
            String algoritmo,
            String modo,
            int ancho,
            int alto,
            byte[] salt,
            byte[] iv,
            byte[] datosCifrados
    ) throws IOException {

        ByteArrayOutputStream buffer = new ByteArrayOutputStream();

        try (DataOutputStream salida = new DataOutputStream(buffer)) {

            salida.write(MAGIC.getBytes(StandardCharsets.UTF_8));
            salida.writeInt(VERSION);

            salida.writeUTF(algoritmo);
            salida.writeUTF(modo);

            salida.writeInt(ancho);
            salida.writeInt(alto);

            salida.writeInt(salt.length);
            salida.write(salt);

            if (iv == null) {
                salida.writeInt(0);
            } else {
                salida.writeInt(iv.length);
                salida.write(iv);
            }

            salida.writeInt(datosCifrados.length);
            salida.write(datosCifrados);
        }

        return buffer.toByteArray();
    }

    /*
     * LEE UN ARCHIVO .ICRYPT.
     */
    public static DatosCifrados leerArchivo(File archivo)
            throws Exception {

        if (archivo == null || !archivo.isFile()) {
            throw new IOException("El archivo no existe.");
        }

        long longitudArchivo = archivo.length();

        if (longitudArchivo <= 0 ||
                longitudArchivo > MAX_DATA + 1024L) {

            throw new IOException("Tamaño de archivo no válido.");
        }

        byte[] contenidoCompleto;

        try (FileInputStream entrada = new FileInputStream(archivo)) {
            contenidoCompleto = entrada.readAllBytes();
        }

        try (DataInputStream entrada = new DataInputStream(
                new ByteArrayInputStream(contenidoCompleto))) {

            // 1. Identificador.
            byte[] magicLeido = new byte[MAGIC.length()];
            entrada.readFully(magicLeido);

            String magic = new String(
                magicLeido,
                StandardCharsets.UTF_8
            );

            if (!MAGIC.equals(magic)) {
                throw new IOException("Formato de archivo incorrecto.");
            }

            // 2. Versión.
            int version = entrada.readInt();

            if (version != VERSION && version != VERSION_RSA) {
                throw new IOException(
                    "Versión de archivo no compatible: " + version
                );
            }

            // 3. Algoritmo.
            String algoritmo = entrada.readUTF();

            if (!algoritmo.equals("AES") &&
                    !algoritmo.equals("DES") &&
                    !algoritmo.equals("HILL") &&
                    !algoritmo.equals("RSA")) {

                throw new IOException("Algoritmo desconocido.");
            }

            if (version == VERSION_RSA && !algoritmo.equals("RSA")) {

                throw new IOException(
                        "La versión 3 solamente admite archivos RSA."
                );
            }

            if (version == VERSION && algoritmo.equals("RSA")) {

                throw new IOException(
                        "Los archivos RSA requieren la versión 3."
                );
            }

            // 4. Modo.
            String modo = entrada.readUTF();

            if (algoritmo.equals("RSA")) {
                if (!modo.equals("DIRECTO")) {
                    throw new IOException("Modo RSA no válido.");
                }
            } else {
                if (!modo.equals("ECB") &&
                        !modo.equals("CBC") &&
                        !modo.equals("CFB")) {

                    throw new IOException("Modo de operación desconocido.");
                }
            }

            // 5. Dimensiones.
            int ancho = entrada.readInt();
            int alto = entrada.readInt();

            if (ancho <= 0 || alto <= 0 ||
                    (long) ancho * alto > MAX_DATA / 4) {

                throw new IOException("Dimensiones no válidas.");
            }

            // 6. Salt.
            int longitudSalt = entrada.readInt();

            if (algoritmo.equals("RSA")) {
                if (longitudSalt != 0) {
                    throw new IOException("RSA no debe contener salt.");
                }
            } else {
                if (longitudSalt <= 0 ||
                        longitudSalt > MAX_SALT) {

                    throw new IOException("Salt no válido.");
                }
            }

            byte[] salt = new byte[longitudSalt];
            entrada.readFully(salt);

            // 7. IV.
            int longitudIV = entrada.readInt();

            if (algoritmo.equals("RSA")) {
                if (longitudIV != 0) {
                    throw new IOException("RSA no debe contener IV.");
                }
            } else {

                int ivEsperado;

                switch (algoritmo) {
                    case "AES":
                        ivEsperado = 16;
                        break;

                    case "DES":
                        ivEsperado = 8;
                        break;

                    case "HILL":
                        ivEsperado = 2;
                        break;

                    default:
                        throw new IOException("Algoritmo desconocido.");
                }

                if (modo.equals("ECB")) {

                    if (longitudIV != 0) {
                        throw new IOException(
                            "El modo ECB no debe contener IV."
                        );
                    }

                } else {

                    if (longitudIV != ivEsperado) {
                        throw new IOException(
                            "Longitud de IV incorrecta."
                        );
                    }
                }
            }

            byte[] iv = null;

            if (longitudIV > 0) {
                iv = new byte[longitudIV];
                entrada.readFully(iv);
            }

            // 8. Datos cifrados (sin restriccion hardcoded % 256 para soportar RSA-1024/2048/4096).
            int longitudDatos = entrada.readInt();

            if (longitudDatos <= 0 ||
                    longitudDatos > MAX_DATA) {

                throw new IOException(
                    "Longitud de datos cifrados no válida."
                );
            }

            if (longitudDatos >
                    entrada.available() - LONGITUD_VERIFICACION) {

                throw new IOException(
                    "El archivo está incompleto o dañado."
                );
            }

            byte[] datos = new byte[longitudDatos];
            entrada.readFully(datos);

            // 9. Código de verificación final (32 bytes):
            //    - SHA-256 (hashIntegridad) para RSA
            //    - HmacSHA256 (hmac) para AES / DES / HILL
            byte[] codigoVerificacion = new byte[LONGITUD_VERIFICACION];
            entrada.readFully(codigoVerificacion);

            if (entrada.available() != 0) {
                throw new IOException(
                    "El archivo contiene información adicional."
                );
            }

            // 10. Contenido que será verificado/autenticado.
            int longitudAutenticada =
                contenidoCompleto.length - LONGITUD_VERIFICACION;

            byte[] contenidoAutenticado = Arrays.copyOf(
                contenidoCompleto,
                longitudAutenticada
            );

            byte[] hmac = null;
            byte[] hashIntegridad = null;

            if (algoritmo.equals("RSA")) {
                hashIntegridad = codigoVerificacion;
            } else {
                hmac = codigoVerificacion;
            }

            return new DatosCifrados(
                algoritmo,
                modo,
                ancho,
                alto,
                salt,
                iv,
                datos,
                hmac,
                hashIntegridad,
                contenidoAutenticado
            );
        }
    }

    /*
     * VERIFICA EL CHECKSUM SHA-256 DE UN ARCHIVO RSA.
     */
    public static boolean verificarIntegridadRSA(DatosCifrados datos) throws Exception {

        if (datos == null || !datos.usaHashIntegridad()) {
            return false;
        }

        byte[] hashCalculado = MessageDigest
                .getInstance("SHA-256")
                .digest(datos.contenidoAutenticado);

        return MessageDigest.isEqual(hashCalculado, datos.hashIntegridad);
    }

    /*
     * VALIDACIONES ANTES DE GUARDAR.
     */
    private static void validarDatos(
            String algoritmo,
            String modo,
            int ancho,
            int alto,
            byte[] salt,
            byte[] iv,
            byte[] datosCifrados,
            SecretKey claveHMAC
    ) {

        if (algoritmo == null ||
                (!algoritmo.equals("AES") &&
                 !algoritmo.equals("DES") &&
                 !algoritmo.equals("HILL"))) {

            throw new IllegalArgumentException(
                "Algoritmo no válido."
            );
        }

        if (modo == null ||
                (!modo.equals("ECB") &&
                 !modo.equals("CBC") &&
                 !modo.equals("CFB"))) {

            throw new IllegalArgumentException(
                "Modo de operación no válido."
            );
        }

        if (ancho <= 0 || alto <= 0 ||
                (long) ancho * alto > MAX_DATA / 4) {

            throw new IllegalArgumentException(
                "Dimensiones de imagen no válidas."
            );
        }

        if (salt == null ||
                salt.length == 0 ||
                salt.length > MAX_SALT) {

            throw new IllegalArgumentException("Salt no válido.");
        }

        if (datosCifrados == null ||
                datosCifrados.length == 0 ||
                datosCifrados.length > MAX_DATA) {

            throw new IllegalArgumentException(
                "Datos cifrados no válidos."
            );
        }

        if (claveHMAC == null) {
            throw new IllegalArgumentException(
                "La clave HMAC no puede ser nula."
            );
        }

        int ivEsperado;

        switch (algoritmo) {
            case "AES":
                ivEsperado = 16;
                break;

            case "DES":
                ivEsperado = 8;
                break;

            case "HILL":
                ivEsperado = 2;
                break;

            default:
                throw new IllegalArgumentException(
                    "Algoritmo no válido."
                );
        }

        if (modo.equals("ECB")) {

            if (iv != null && iv.length != 0) {
                throw new IllegalArgumentException(
                    "ECB no debe utilizar IV."
                );
            }

        } else {

            if (iv == null || iv.length != ivEsperado) {
                throw new IllegalArgumentException(
                    "Longitud de IV incorrecta."
                );
            }
        }
    }

    /*
     * CLASE PARA ALMACENAR LOS DATOS RECUPERADOS.
     * Diferencia claramente:
     *  - hmac: etiqueta HmacSHA256 (AES, DES, HILL).
     *  - hashIntegridad: checksum SHA-256 (RSA).
     */
    public static class DatosCifrados {

        public final String algoritmo;
        public final String modo;

        public final int ancho;
        public final int alto;

        public final byte[] salt;
        public final byte[] iv;
        public final byte[] datos;

        // Autenticacion HMAC-SHA-256 (solo AES, DES, HILL; null en RSA)
        public final byte[] hmac;

        // Checksum SHA-256 de integridad (solo RSA; null en AES, DES, HILL)
        public final byte[] hashIntegridad;

        public final byte[] contenidoAutenticado;

        public DatosCifrados(
                String algoritmo,
                String modo,
                int ancho,
                int alto,
                byte[] salt,
                byte[] iv,
                byte[] datos,
                byte[] hmac,
                byte[] hashIntegridad,
                byte[] contenidoAutenticado
        ) {

            this.algoritmo = algoritmo;
            this.modo = modo;

            this.ancho = ancho;
            this.alto = alto;

            this.salt = salt;
            this.iv = iv;
            this.datos = datos;

            this.hmac = hmac;
            this.hashIntegridad = hashIntegridad;

            this.contenidoAutenticado = contenidoAutenticado;
        }

        public boolean usaHmac() {
            return hmac != null;
        }

        public boolean usaHashIntegridad() {
            return hashIntegridad != null;
        }
    }
}
