
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.crypto.SecretKey;

public class CryptoFileManager {

    private static final String MAGIC = "ICRYPT01";
    private static final int VERSION = 2;

    private static final int MAX_SALT = 64;
    private static final int MAX_DATA = 100_000_000;
    private static final int LONGITUD_HMAC = 32;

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
     * GUARDA ARCHIVOS UTILIZANDO AES, DES O HILL.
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

        // HMAC-SHA-256 para comprobar integridad.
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

            if (version != VERSION) {
                throw new IOException(
                    "Versión de archivo no compatible: " + version
                );
            }

            // 3. Algoritmo.
            String algoritmo = entrada.readUTF();

            if (!algoritmo.equals("AES") &&
                    !algoritmo.equals("DES") &&
                    !algoritmo.equals("HILL")) {

                throw new IOException("Algoritmo desconocido.");
            }

            // 4. Modo.
            String modo = entrada.readUTF();

            if (!modo.equals("ECB") &&
                    !modo.equals("CBC") &&
                    !modo.equals("CFB")) {

                throw new IOException("Modo de operación desconocido.");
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

            if (longitudSalt <= 0 ||
                    longitudSalt > MAX_SALT) {

                throw new IOException("Salt no válido.");
            }

            byte[] salt = new byte[longitudSalt];
            entrada.readFully(salt);

            // 7. IV.
            int longitudIV = entrada.readInt();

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

            byte[] iv = null;

            if (longitudIV > 0) {
                iv = new byte[longitudIV];
                entrada.readFully(iv);
            }

            // 8. Datos cifrados.
            int longitudDatos = entrada.readInt();

            if (longitudDatos <= 0 ||
                    longitudDatos > MAX_DATA) {

                throw new IOException(
                    "Longitud de datos cifrados no válida."
                );
            }

            if (longitudDatos >
                    entrada.available() - LONGITUD_HMAC) {

                throw new IOException(
                    "El archivo está incompleto o dañado."
                );
            }

            byte[] datos = new byte[longitudDatos];
            entrada.readFully(datos);

            // 9. HMAC.
            byte[] hmac = new byte[LONGITUD_HMAC];
            entrada.readFully(hmac);

            if (entrada.available() != 0) {
                throw new IOException(
                    "El archivo contiene información adicional."
                );
            }

            // 10. Contenido que será autenticado.
            int longitudAutenticada =
                contenidoCompleto.length - LONGITUD_HMAC;

            byte[] contenidoAutenticado = Arrays.copyOf(
                contenidoCompleto,
                longitudAutenticada
            );

            return new DatosCifrados(
                algoritmo,
                modo,
                ancho,
                alto,
                salt,
                iv,
                datos,
                hmac,
                contenidoAutenticado
            );
        }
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
     */
    public static class DatosCifrados {

        public final String algoritmo;
        public final String modo;

        public final int ancho;
        public final int alto;

        public final byte[] salt;
        public final byte[] iv;
        public final byte[] datos;
        public final byte[] hmac;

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

            this.contenidoAutenticado = contenidoAutenticado;
        }
    }
}
