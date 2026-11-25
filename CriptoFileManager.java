
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;

public class CryptoFileManager {

    private static final String MAGIC = "ICRYPT01";

    private static final int VERSION = 1;
    private static final int MAX_SALT = 64;
    private static final int MAX_IV = 16;
    private static final int MAX_DATA = 100_000_000;

    // Guardar una imagen cifrada en formato .icrypt
    public static void guardarArchivo(
            File destino,
            String modo,
            int ancho,
            int alto,
            byte[] salt,
            byte[] iv,
            byte[] datosCifrados
    ) throws IOException {

        if (ancho <= 0 || alto <= 0
                || salt == null || salt.length < 16
                || salt.length > MAX_SALT
                || datosCifrados == null
                || datosCifrados.length > MAX_DATA) {
            throw new IllegalArgumentException(
                "Metadatos o datos cifrados no validos."
            );
        }

        if (!modo.equals("ECB")
                && !modo.equals("CBC")
                && !modo.equals("CFB")) {
            throw new IllegalArgumentException("Modo no valido.");
        }

        if (modo.equals("ECB")) {
            if (iv != null && iv.length != 0) {
                throw new IllegalArgumentException(
                    "ECB no debe contener IV."
                );
            }
        } else if (iv == null || iv.length != 16) {
            throw new IllegalArgumentException(
                "CBC y CFB requieren un IV de 16 bytes."
            );
        }

        try (DataOutputStream salida = new DataOutputStream(
                new FileOutputStream(destino))) {

            salida.writeUTF(MAGIC);
            salida.writeInt(VERSION);

            salida.writeUTF("AES");
            salida.writeUTF(modo);

            salida.writeInt(ancho);
            salida.writeInt(alto);

            salida.writeInt(salt.length);
            salida.write(salt);

            int longitudIV = iv == null ? 0 : iv.length;
            salida.writeInt(longitudIV);

            if (iv != null) {
                salida.write(iv);
            }

            salida.writeInt(datosCifrados.length);
            salida.write(datosCifrados);
        }
    }

    // Leer un archivo .icrypt
    public static DatosCifrados leerArchivo(File archivo)
            throws IOException {

        try (DataInputStream entrada = new DataInputStream(
                new FileInputStream(archivo))) {

            String magic = entrada.readUTF();

            if (!MAGIC.equals(magic)) {
                throw new IOException(
                    "El archivo no es un archivo ImageCrypt."
                );
            }

            int version = entrada.readInt();

            if (version != VERSION) {
                throw new IOException(
                    "Version de archivo no compatible."
                );
            }

            String algoritmo = entrada.readUTF();
            String modo = entrada.readUTF();

            if (!algoritmo.equals("AES")
                    || !(modo.equals("ECB")
                    || modo.equals("CBC")
                    || modo.equals("CFB"))) {
                throw new IOException(
                    "Algoritmo o modo no valido."
                );
            }

            int ancho = entrada.readInt();
            int alto = entrada.readInt();

            if (ancho <= 0 || alto <= 0
                    || (long) ancho * alto * 4 > MAX_DATA) {
                throw new IOException(
                    "Dimensiones no validas."
                );
            }

            int longitudSalt = entrada.readInt();

            if (longitudSalt < 16 || longitudSalt > MAX_SALT) {
                throw new IOException("Salt no valido.");
            }

            byte[] salt = entrada.readNBytes(longitudSalt);

            if (salt.length != longitudSalt) {
                throw new IOException("Archivo incompleto.");
            }

            int longitudIV = entrada.readInt();

            if (modo.equals("ECB") && longitudIV != 0) {
                throw new IOException("IV no valido para ECB.");
            }

            if (!modo.equals("ECB") && longitudIV != 16) {
                throw new IOException("IV no valido.");
            }

            if (longitudIV < 0 || longitudIV > MAX_IV) {
                throw new IOException("Longitud IV no valida.");
            }

            byte[] iv = entrada.readNBytes(longitudIV);

            if (iv.length != longitudIV) {
                throw new IOException("Archivo incompleto.");
            }

            int longitudDatos = entrada.readInt();

            if (longitudDatos <= 0 || longitudDatos > MAX_DATA) {
                throw new IOException(
                    "Longitud de datos no valida."
                );
            }

            byte[] datos = entrada.readNBytes(longitudDatos);

            if (datos.length != longitudDatos
                    || entrada.read() != -1) {
                throw new IOException(
                    "Archivo incompleto o con datos adicionales."
                );
            }

            return new DatosCifrados(
                algoritmo,
                modo,
                ancho,
                alto,
                salt,
                iv,
                datos
            );
        }
    }

    // Estructura que contiene los datos recuperados
    public static class DatosCifrados {

        public final String algoritmo;
        public final String modo;

        public final int ancho;
        public final int alto;

        public final byte[] salt;
        public final byte[] iv;
        public final byte[] datos;

        public DatosCifrados(
                String algoritmo,
                String modo,
                int ancho,
                int alto,
                byte[] salt,
                byte[] iv,
                byte[] datos) {

            this.algoritmo = algoritmo;
            this.modo = modo;
            this.ancho = ancho;
            this.alto = alto;
            this.salt = salt;
            this.iv = iv;
            this.datos = datos;
        }
    }
}
