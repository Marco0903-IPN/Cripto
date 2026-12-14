import java.awt.*;
import java.awt.geom.AffineTransform;
import java.awt.image.BufferedImage;
import javax.swing.*;

/**
 * Una de las tres vistas de comparacion: titulo, imagen escalada de forma
 * proporcional, descripcion y los primeros bytes de sus datos.
 */
final class VisorImagen extends JPanel {

    private final Lienzo lienzo;
    private final JLabel descripcion = new JLabel(" ");
    private final JLabel bytes = new JLabel(" ");

    VisorImagen(String titulo, String mensajeVacio) {
        super(new BorderLayout(0, 8));
        setOpaque(false);
        setBorder(Tema.margen(10, 10, 10, 10));

        JLabel encabezado = new JLabel(titulo);
        encabezado.setFont(Tema.titulo(15f));
        encabezado.setForeground(Tema.MESA_TEXTO);
        add(encabezado, BorderLayout.NORTH);

        lienzo = new Lienzo(mensajeVacio);
        add(lienzo, BorderLayout.CENTER);

        descripcion.setFont(Tema.texto(12f));
        descripcion.setForeground(Tema.MESA_SUAVE);
        bytes.setFont(Tema.mono(11.5f));
        bytes.setForeground(Tema.MESA_BYTES);

        JPanel pie = new JPanel(new GridLayout(2, 1, 0, 2));
        pie.setOpaque(false);
        pie.add(descripcion);
        pie.add(bytes);
        add(pie, BorderLayout.SOUTH);
    }

    /**
     * @param imagen  imagen a mostrar
     * @param detalle texto bajo la imagen
     * @param muestra primeros bytes de los datos (puede ser null)
     */
    void mostrar(BufferedImage imagen, String detalle, byte[] muestra) {
        lienzo.setImagen(imagen);
        descripcion.setText(detalle);
        descripcion.setToolTipText(detalle);
        bytes.setText(formatear(muestra));
        bytes.setToolTipText(muestra == null ? null : "Primeros bytes de los datos (hexadecimal)");
    }

    void limpiar() {
        lienzo.setImagen(null);
        descripcion.setText(" ");
        descripcion.setToolTipText(null);
        bytes.setText(" ");
        bytes.setToolTipText(null);
    }

    boolean tieneImagen() {
        return lienzo.imagen != null;
    }

    private static String formatear(byte[] muestra) {
        if (muestra == null || muestra.length == 0) {
            return " ";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(8, muestra.length); i++) {
            if (i > 0) {
                sb.append(i % 4 == 0 ? "  " : " ");
            }
            sb.append(String.format("%02X", muestra[i] & 0xFF));
        }
        return sb.toString();
    }

    @Override
    protected void paintComponent(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        Tema.suavizar(g2);
        g2.setColor(Tema.MESA_MARCO);
        g2.fillRoundRect(0, 0, getWidth(), getHeight(), 14, 14);
        g2.dispose();
    }

    private static final class Lienzo extends JComponent {

        private final String mensajeVacio;
        private BufferedImage imagen;
        private BufferedImage cache;

        Lienzo(String mensajeVacio) {
            this.mensajeVacio = mensajeVacio;
            setPreferredSize(new Dimension(240, 240));
            setMinimumSize(new Dimension(80, 80));
        }

        void setImagen(BufferedImage nueva) {
            imagen = nueva;
            cache = null;
            repaint();
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            Tema.suavizar(g2);

            if (imagen == null) {
                pintarVacio(g2);
                g2.dispose();
                return;
            }

            // Escalado proporcional: se usa el factor mas pequeno de los dos ejes.
            double escala = Math.min(
                    (double) getWidth() / imagen.getWidth(),
                    (double) getHeight() / imagen.getHeight());
            int ancho = Math.max(1, (int) Math.round(imagen.getWidth() * escala));
            int alto = Math.max(1, (int) Math.round(imagen.getHeight() * escala));
            int x = (getWidth() - ancho) / 2;
            int y = (getHeight() - alto) / 2;

            if (imagen.getColorModel().hasAlpha()) {
                pintarCuadricula(g2, x, y, ancho, alto);
            }

            AffineTransform t = g2.getTransform();
            int anchoReal = Math.max(1, (int) Math.round(ancho * t.getScaleX()));
            int altoReal = Math.max(1, (int) Math.round(alto * t.getScaleY()));

            if (anchoReal >= imagen.getWidth()) {
                // Al ampliar se conservan los pixeles nitidos.
                g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION,
                        RenderingHints.VALUE_INTERPOLATION_NEAREST_NEIGHBOR);
                g2.drawImage(imagen, x, y, ancho, alto, null);
            } else {
                if (cache == null || cache.getWidth() != anchoReal || cache.getHeight() != altoReal) {
                    cache = reducir(imagen, anchoReal, altoReal);
                }
                g2.setRenderingHint(RenderingHints.KEY_INTERPOLATION,
                        RenderingHints.VALUE_INTERPOLATION_BILINEAR);
                g2.drawImage(cache, x, y, ancho, alto, null);
            }
            g2.dispose();
        }

        private void pintarVacio(Graphics2D g2) {
            g2.setColor(new Color(0x37445E));
            g2.setStroke(new BasicStroke(1f, BasicStroke.CAP_BUTT, BasicStroke.JOIN_MITER,
                    10f, new float[]{5f, 5f}, 0f));
            g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, 10, 10);

            g2.setFont(Tema.texto(12.5f));
            g2.setColor(Tema.MESA_SUAVE);
            FontMetrics fm = g2.getFontMetrics();

            java.util.List<String> lineas = new java.util.ArrayList<>();
            StringBuilder linea = new StringBuilder();
            for (String palabra : mensajeVacio.split(" ")) {
                if (linea.length() > 0 && fm.stringWidth(linea + " " + palabra) > getWidth() - 24) {
                    lineas.add(linea.toString());
                    linea.setLength(0);
                }
                if (linea.length() > 0) {
                    linea.append(' ');
                }
                linea.append(palabra);
            }
            lineas.add(linea.toString());

            int y = (getHeight() - lineas.size() * fm.getHeight()) / 2 + fm.getAscent();
            for (String l : lineas) {
                g2.drawString(l, (getWidth() - fm.stringWidth(l)) / 2, y);
                y += fm.getHeight();
            }
        }

        private static void pintarCuadricula(Graphics2D g2, int x, int y, int ancho, int alto) {
            g2.setColor(Color.WHITE);
            g2.fillRect(x, y, ancho, alto);
            g2.setColor(new Color(0xD9DEE7));
            int lado = 8;
            for (int fila = 0; fila * lado < alto; fila++) {
                for (int col = fila % 2; col * lado < ancho; col += 2) {
                    g2.fillRect(x + col * lado, y + fila * lado,
                            Math.min(lado, ancho - col * lado),
                            Math.min(lado, alto - fila * lado));
                }
            }
        }

        /** Reduce por mitades para no perder detalle al escalar imagenes grandes. */
        private static BufferedImage reducir(BufferedImage origen, int ancho, int alto) {
            BufferedImage actual = origen;
            int w = origen.getWidth();
            int h = origen.getHeight();
            do {
                w = Math.max(ancho, w / 2);
                h = Math.max(alto, h / 2);
                BufferedImage paso = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
                Graphics2D g = paso.createGraphics();
                g.setRenderingHint(RenderingHints.KEY_INTERPOLATION,
                        RenderingHints.VALUE_INTERPOLATION_BILINEAR);
                g.drawImage(actual, 0, 0, w, h, null);
                g.dispose();
                actual = paso;
            } while (w != ancho || h != alto);
            return actual;
        }
    }
}
