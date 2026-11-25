
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import javax.imageio.ImageIO;

public class ImageManager {

    // Cargar una imagen desde el archivo seleccionado
    public static BufferedImage loadImage(File archivo)
            throws IOException {

        BufferedImage imagen = ImageIO.read(archivo);

        if (imagen == null) {
            throw new IOException(
                "El archivo seleccionado no es una imagen valida."
            );
        }

        return imagen;
    }

    // Obtener informacion de la imagen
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

    // Convertir la imagen en un arreglo de bytes
    public static byte[] imageToBytes(BufferedImage imagen) {

        int ancho = imagen.getWidth();
        int alto = imagen.getHeight();

        long longitud = (long) ancho * alto * 4;

        if (longitud > Integer.MAX_VALUE) {
            throw new IllegalArgumentException(
                "La imagen es demasiado grande."
            );
        }

        byte[] datos = new byte[(int) longitud];

        int posicion = 0;

        for (int y = 0; y < alto; y++) {
            for (int x = 0; x < ancho; x++) {

                int pixel = imagen.getRGB(x, y);

                int alfa = (pixel >> 24) & 0xFF;
                int rojo = (pixel >> 16) & 0xFF;
                int verde = (pixel >> 8) & 0xFF;
                int azul = pixel & 0xFF;

                datos[posicion++] = (byte) rojo;
                datos[posicion++] = (byte) verde;
                datos[posicion++] = (byte) azul;
                datos[posicion++] = (byte) alfa;
            }
        }

        return datos;
    }

    // Reconstruir una imagen a partir de sus bytes
    public static BufferedImage bytesToImage(
            byte[] datos, int ancho, int alto) {

        if (ancho <= 0 || alto <= 0) {
            throw new IllegalArgumentException(
                "Las dimensiones deben ser positivas."
            );
        }

        long longitudEsperada = (long) ancho * alto * 4;

        if (longitudEsperada != datos.length) {
            throw new IllegalArgumentException(
                "La cantidad de bytes no coincide con las dimensiones."
            );
        }

        BufferedImage imagen = new BufferedImage(
            ancho,
            alto,
            BufferedImage.TYPE_INT_ARGB
        );

        int posicion = 0;

        for (int y = 0; y < alto; y++) {
            for (int x = 0; x < ancho; x++) {

                int rojo = datos[posicion++] & 0xFF;
                int verde = datos[posicion++] & 0xFF;
                int azul = datos[posicion++] & 0xFF;
                int alfa = datos[posicion++] & 0xFF;

                int pixel = (alfa << 24)
                          | (rojo << 16)
                          | (verde << 8)
                          | azul;

                imagen.setRGB(x, y, pixel);
            }
        }

        return imagen;
    }

    // Guardar la imagen reconstruida en formato PNG
    public static void saveImage(
            BufferedImage imagen, File destino)
            throws IOException {

        boolean guardada = ImageIO.write(
            imagen,
            "png",
            destino
        );

        if (!guardada) {
            throw new IOException(
                "No se pudo guardar la imagen."
            );
        }
    }
}
