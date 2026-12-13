import java.awt.image.BufferedImage;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

public class HashValidator {

    public record ResultadoValidacionHash(
            String hashOriginal,
            String hashRecuperada,
            boolean coinciden,
            String mensaje
    ) {}

    public static String calcularSHA256(byte[] datos) {
        if (datos == null) {
            throw new IllegalArgumentException("Los datos para calcular SHA-256 no pueden ser nulos.");
        }
        return convertirAHex(calcularDigesto(datos));
    }

    public static String calcularSHA256Imagen(BufferedImage imagen) {
        if (imagen == null) {
            throw new IllegalArgumentException("La imagen no puede ser nula.");
        }
        return calcularSHA256(ImageManager.imageToBytes(imagen));
    }

    public static String calcularSHA256Archivo(File archivo) throws IOException {
        if (archivo == null || !archivo.isFile()) {
            throw new IOException("El archivo no existe.");
        }

        MessageDigest digest = obtenerDigestSHA256();
        byte[] buffer = new byte[8192];
        try (FileInputStream fis = new FileInputStream(archivo)) {
            int leidos;
            while ((leidos = fis.read(buffer)) != -1) {
                digest.update(buffer, 0, leidos);
            }
        }
        return convertirAHex(digest.digest());
    }

    public static ResultadoValidacionHash compararImagenes(BufferedImage original, BufferedImage recuperada) {
        if (original == null || recuperada == null) {
            throw new IllegalArgumentException("Se requieren ambas imagenes para comparar hashes.");
        }

        byte[] digestoOriginal = calcularDigesto(ImageManager.imageToBytes(original));
        byte[] digestoRecuperada = calcularDigesto(ImageManager.imageToBytes(recuperada));

        boolean coinciden = MessageDigest.isEqual(digestoOriginal, digestoRecuperada);
        String hexOriginal = convertirAHex(digestoOriginal);
        String hexRecuperada = convertirAHex(digestoRecuperada);
        String mensaje = coinciden
                ? "COINCIDEN: los pixeles RGBA recuperados son identicos a los originales."
                : "NO COINCIDEN: los pixeles recuperados difieren de la imagen original.";

        return new ResultadoValidacionHash(hexOriginal, hexRecuperada, coinciden, mensaje);
    }

    public static ResultadoValidacionHash compararConArchivoRecuperado(
            BufferedImage original,
            File archivoRecuperado
    ) throws IOException {
        BufferedImage recuperada = ImageManager.loadImage(archivoRecuperado);
        return compararImagenes(original, recuperada);
    }

    public static boolean compararHashesHex(String hashA, String hashB) {
        if (hashA == null || hashB == null) {
            return false;
        }
        byte[] bytesA = hashA.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        byte[] bytesB = hashB.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(bytesA, bytesB);
    }

    private static byte[] calcularDigesto(byte[] datos) {
        return obtenerDigestSHA256().digest(datos);
    }

    private static MessageDigest obtenerDigestSHA256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 no disponible en esta JVM.", ex);
        }
    }

    private static String convertirAHex(byte[] digesto) {
        StringBuilder sb = new StringBuilder(digesto.length * 2);
        for (byte b : digesto) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }
}
