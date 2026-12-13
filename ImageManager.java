import java.awt.image.BufferedImage;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.util.Iterator;
import java.util.Locale;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStream;
import javax.swing.filechooser.FileNameExtensionFilter;

public class ImageManager {

    public static final long MAX_FILE_SIZE_BYTES = 50L * 1024 * 1024;
    public static final int MAX_WIDTH = 10_000;
    public static final int MAX_HEIGHT = 10_000;
    public static final long MAX_PIXELS = 25_000_000L;

    public record ImageMetadata(
            String nombreArchivo,
            String formatoReal,
            int ancho,
            int alto,
            long totalPixeles,
            long tamanoArchivoBytes,
            long bytesRGBA
    ) {
        public String tamanoLegible() {
            if (tamanoArchivoBytes < 0) {
                return "No disponible";
            }
            if (tamanoArchivoBytes < 1024) {
                return tamanoArchivoBytes + " B";
            }
            double kb = tamanoArchivoBytes / 1024.0;
            if (kb < 1024.0) {
                return String.format(Locale.US, "%,d bytes (%.2f KB)", tamanoArchivoBytes, kb);
            }
            double mb = kb / 1024.0;
            return String.format(Locale.US, "%,d bytes (%.2f MB)", tamanoArchivoBytes, mb);
        }
    }

    public static FileNameExtensionFilter crearFiltroImagenes() {
        return new FileNameExtensionFilter(
                "Imagenes BMP, PNG, JPG y JPEG",
                "bmp", "png", "jpg", "jpeg"
        );
    }

    /**
     * Valida existencia, tamaño y Magic Bytes reales antes de usar ImageIO.
     */
    public static String detectarYValidarFormato(File archivo) throws IOException {
        if (archivo == null || !archivo.isFile() || !archivo.canRead()) {
            throw new IOException("El archivo no existe o no se puede leer.");
        }

        long tamano = archivo.length();
        if (tamano <= 0) {
            throw new IOException("El archivo esta vacio.");
        }
        if (tamano > MAX_FILE_SIZE_BYTES) {
            throw new IOException("El archivo supera el limite permitido de 50 MB.");
        }

        byte[] cabecera = new byte[12];
        int leidos;
        try (FileInputStream fis = new FileInputStream(archivo)) {
            leidos = fis.read(cabecera);
        }

        if (leidos >= 2 && cabecera[0] == 0x42 && cabecera[1] == 0x4D) {
            return "BMP";
        }

        if (leidos >= 8
                && (cabecera[0] & 0xFF) == 0x89
                && cabecera[1] == 0x50
                && cabecera[2] == 0x4E
                && cabecera[3] == 0x47
                && cabecera[4] == 0x0D
                && cabecera[5] == 0x0A
                && cabecera[6] == 0x1A
                && cabecera[7] == 0x0A) {
            return "PNG";
        }

        if (leidos >= 3
                && (cabecera[0] & 0xFF) == 0xFF
                && (cabecera[1] & 0xFF) == 0xD8
                && (cabecera[2] & 0xFF) == 0xFF) {
            return "JPEG";
        }

        throw new IOException(
                "Formato no permitido o encabezado invalido. Solo se aceptan BMP, PNG, JPG y JPEG."
        );
    }

    public static BufferedImage loadImage(File archivo) throws IOException {
        String formatoEsperado = detectarYValidarFormato(archivo);

        try (ImageInputStream iis = ImageIO.createImageInputStream(archivo)) {
            if (iis == null) {
                throw new IOException("No se pudo abrir el flujo de la imagen.");
            }

            Iterator<ImageReader> readers = ImageIO.getImageReaders(iis);
            if (!readers.hasNext()) {
                throw new IOException("El archivo no corresponde a una imagen soportada.");
            }

            ImageReader reader = readers.next();
            try {
                String formatoReader = normalizarFormato(reader.getFormatName());
                if (!formatoEsperado.equals(formatoReader)) {
                    throw new IOException(
                            "El contenido real (" + formatoReader
                            + ") no coincide con el encabezado (" + formatoEsperado + ")."
                    );
                }

                reader.setInput(iis, true, true);
                int ancho = reader.getWidth(0);
                int alto = reader.getHeight(0);
                validarDimensiones(ancho, alto);

                BufferedImage imagen = reader.read(0);
                if (imagen == null) {
                    throw new IOException("No se pudo decodificar la imagen.");
                }
                return imagen;
            } finally {
                reader.dispose();
            }
        }
    }

    public static ImageMetadata getImageMetadata(BufferedImage imagen, File archivo) throws IOException {
        if (imagen == null) {
            throw new IllegalArgumentException("La imagen no puede ser nula.");
        }

        int ancho = imagen.getWidth();
        int alto = imagen.getHeight();
        long pixeles = (long) ancho * alto;
        long bytesRGBA = pixeles * 4;

        if (archivo == null) {
            return new ImageMetadata("En memoria", "RGBA", ancho, alto, pixeles, -1L, bytesRGBA);
        }

        String formato = detectarYValidarFormato(archivo);
        return new ImageMetadata(
                archivo.getName(),
                formato,
                ancho,
                alto,
                pixeles,
                archivo.length(),
                bytesRGBA
        );
    }

    public static String getImageInfo(BufferedImage imagen, File archivo) throws IOException {
        ImageMetadata meta = getImageMetadata(imagen, archivo);
        return "Archivo: " + meta.nombreArchivo() + "\n"
                + "Formato verificado: " + meta.formatoReal() + "\n"
                + "Ancho: " + meta.ancho() + " pixeles\n"
                + "Alto: " + meta.alto() + " pixeles\n"
                + "Total de pixeles: " + meta.totalPixeles() + "\n"
                + "Tamano del archivo: " + meta.tamanoLegible() + "\n"
                + "Bytes RGBA: " + meta.bytesRGBA();
    }

    public static String getImageInfo(BufferedImage imagen) {
        int ancho = imagen.getWidth();
        int alto = imagen.getHeight();
        long pixeles = (long) ancho * alto;
        long bytes = pixeles * 4;

        return "Ancho: " + ancho + " pixeles\n"
                + "Alto: " + alto + " pixeles\n"
                + "Total de pixeles: " + pixeles + "\n"
                + "Bytes RGBA: " + bytes;
    }

    public static byte[] imageToBytes(BufferedImage imagen) {
        int ancho = imagen.getWidth();
        int alto = imagen.getHeight();
        long longitud = (long) ancho * alto * 4;

        if (longitud > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("La imagen es demasiado grande.");
        }

        byte[] datos = new byte[(int) longitud];
        int posicion = 0;

        for (int y = 0; y < alto; y++) {
            for (int x = 0; x < ancho; x++) {
                int pixel = imagen.getRGB(x, y);
                datos[posicion++] = (byte) ((pixel >> 16) & 0xFF);
                datos[posicion++] = (byte) ((pixel >> 8) & 0xFF);
                datos[posicion++] = (byte) (pixel & 0xFF);
                datos[posicion++] = (byte) ((pixel >> 24) & 0xFF);
            }
        }

        return datos;
    }

    public static BufferedImage bytesToImage(byte[] datos, int ancho, int alto) {
        if (ancho <= 0 || alto <= 0) {
            throw new IllegalArgumentException("Las dimensiones deben ser positivas.");
        }

        long longitudEsperada = (long) ancho * alto * 4;
        if (datos == null || longitudEsperada != datos.length) {
            throw new IllegalArgumentException("La cantidad de bytes no coincide con las dimensiones.");
        }

        BufferedImage imagen = new BufferedImage(ancho, alto, BufferedImage.TYPE_INT_ARGB);
        int posicion = 0;

        for (int y = 0; y < alto; y++) {
            for (int x = 0; x < ancho; x++) {
                int rojo = datos[posicion++] & 0xFF;
                int verde = datos[posicion++] & 0xFF;
                int azul = datos[posicion++] & 0xFF;
                int alfa = datos[posicion++] & 0xFF;

                int pixel = (alfa << 24) | (rojo << 16) | (verde << 8) | azul;
                imagen.setRGB(x, y, pixel);
            }
        }

        return imagen;
    }

    public static void saveImage(BufferedImage imagen, File destino) throws IOException {
        if (imagen == null || destino == null) {
            throw new IllegalArgumentException("La imagen y el archivo de destino son obligatorios.");
        }

        boolean guardada = ImageIO.write(imagen, "png", destino);
        if (!guardada) {
            throw new IOException("No se pudo guardar la imagen.");
        }
    }

    private static void validarDimensiones(int ancho, int alto) throws IOException {
        if (ancho <= 0 || alto <= 0) {
            throw new IOException("Las dimensiones de la imagen deben ser positivas.");
        }
        if (ancho > MAX_WIDTH || alto > MAX_HEIGHT || (long) ancho * alto > MAX_PIXELS) {
            throw new IOException(
                    "Las dimensiones (" + ancho + "x" + alto
                    + ") superan el limite permitido de " + MAX_PIXELS + " pixeles."
            );
        }
    }

    private static String normalizarFormato(String formato) {
        if (formato == null) {
            return "";
        }
        String upper = formato.trim().toUpperCase(Locale.ROOT);
        return "JPG".equals(upper) ? "JPEG" : upper;
    }
}
