import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.util.function.BiConsumer;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTextField;

public class InfoHashPanel extends JPanel {

    private static final Color COLOR_NEUTRO_BG = new Color(241, 245, 249);
    private static final Color COLOR_NEUTRO_FG = new Color(51, 65, 85);
    private static final Color COLOR_AMBAR_BG = new Color(254, 243, 199);
    private static final Color COLOR_AMBAR_FG = new Color(146, 64, 14);
    private static final Color COLOR_VERDE_BG = new Color(220, 252, 231);
    private static final Color COLOR_VERDE_FG = new Color(22, 101, 52);
    private static final Color COLOR_ROJO_BG = new Color(254, 226, 226);
    private static final Color COLOR_ROJO_FG = new Color(153, 27, 27);

    private final JLabel archivoValue = new JLabel("-");
    private final JLabel formatoValue = new JLabel("-");
    private final JLabel dimensionesValue = new JLabel("-");
    private final JLabel pixelesValue = new JLabel("-");
    private final JLabel tamanoArchivoValue = new JLabel("-");
    private final JLabel bytesRGBAValue = new JLabel("-");

    private final JTextField hashOriginalField = crearCampoHash();
    private final JTextField hashRecuperadaField = crearCampoHash();
    private final JLabel estadoBadge = new Tema.Insignia("Sin validacion de hash");
    private final JButton cargarOriginalBtn = new JButton("Cargar original para comparar");

    private BufferedImage imagenOriginalActual;
    private BufferedImage imagenRecuperadaActual;
    private String hashOriginalActual = "";
    private String hashRecuperadaActual = "";
    private BiConsumer<BufferedImage, File> onOriginalCargada;

    public InfoHashPanel() {
        setLayout(new GridBagLayout());
        setOpaque(false);

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.BOTH;
        gbc.weightx = 0.4;
        gbc.weighty = 1;
        gbc.insets = new Insets(0, 0, 0, 12);
        add(crearPanelInformacion(), gbc);

        gbc.weightx = 0.6;
        gbc.insets = new Insets(0, 0, 0, 0);
        add(crearPanelHashes(), gbc);

        Tema.secundario(cargarOriginalBtn);
        actualizarEstadoBadge(
                "Sin imagen cargada",
                COLOR_NEUTRO_BG,
                COLOR_NEUTRO_FG
        );
        cargarOriginalBtn.setVisible(false);
        cargarOriginalBtn.addActionListener(e -> seleccionarOriginalParaComparar());
    }

    public void setOnOriginalCargada(BiConsumer<BufferedImage, File> listener) {
        this.onOriginalCargada = listener;
    }

    public void mostrarImagenOriginal(BufferedImage imagen, File archivo) throws IOException {
        if (imagen == null) {
            throw new IllegalArgumentException("La imagen original no puede ser nula.");
        }

        ImageManager.ImageMetadata meta = ImageManager.getImageMetadata(imagen, archivo);
        archivoValue.setText(meta.nombreArchivo());
        formatoValue.setText(meta.formatoReal());
        dimensionesValue.setText(meta.ancho() + " x " + meta.alto() + " px");
        pixelesValue.setText(String.format("%,d", meta.totalPixeles()));
        tamanoArchivoValue.setText(meta.tamanoLegible());
        bytesRGBAValue.setText(String.format("%,d bytes", meta.bytesRGBA()));

        this.imagenOriginalActual = imagen;
        this.hashOriginalActual = HashValidator.calcularSHA256Imagen(imagen);
        hashOriginalField.setText(hashOriginalActual);
        hashOriginalField.setToolTipText(hashOriginalActual);
        hashOriginalField.setCaretPosition(0);

        if (imagenRecuperadaActual != null) {
            HashValidator.ResultadoValidacionHash resultado =
                    HashValidator.compararImagenes(imagenOriginalActual, imagenRecuperadaActual);
            mostrarComparacion(resultado);
        } else {
            cargarOriginalBtn.setVisible(false);
            actualizarEstadoBadge(
                    "SHA-256 original calculado. Listo para cifrar.",
                    COLOR_NEUTRO_BG,
                    COLOR_NEUTRO_FG
            );
        }
    }

    public void mostrarResultadoDescifrado(BufferedImage imagenRecuperada) {
        if (imagenRecuperada == null) {
            throw new IllegalArgumentException("La imagen recuperada no puede ser nula.");
        }

        this.imagenRecuperadaActual = imagenRecuperada;

        if (imagenOriginalActual != null) {
            HashValidator.ResultadoValidacionHash resultado =
                    HashValidator.compararImagenes(imagenOriginalActual, imagenRecuperada);
            mostrarComparacion(resultado);
        } else {
            this.hashRecuperadaActual = HashValidator.calcularSHA256Imagen(imagenRecuperada);
            hashRecuperadaField.setText(hashRecuperadaActual);
            cargarOriginalBtn.setVisible(true);
            actualizarEstadoBadge(
                    "Descifrado listo. Carga la imagen original para validar SHA-256.",
                    COLOR_AMBAR_BG,
                    COLOR_AMBAR_FG
            );
        }
    }

    public void mostrarResultadoDescifrado(File archivoRecuperado) throws IOException {
        BufferedImage recuperada = ImageManager.loadImage(archivoRecuperado);
        mostrarResultadoDescifrado(recuperada);
    }

    public void mostrarComparacion(HashValidator.ResultadoValidacionHash resultado) {
        if (resultado == null) {
            return;
        }

        this.hashOriginalActual = resultado.hashOriginal();
        this.hashRecuperadaActual = resultado.hashRecuperada();
        hashOriginalField.setText(hashOriginalActual);
        hashRecuperadaField.setText(hashRecuperadaActual);
        hashOriginalField.setCaretPosition(0);
        hashRecuperadaField.setCaretPosition(0);
        hashRecuperadaField.setToolTipText(hashRecuperadaActual);
        cargarOriginalBtn.setVisible(false);

        if (resultado.coinciden()) {
            actualizarEstadoBadge(
                    "COINCIDEN - Integridad 100% verificada",
                    COLOR_VERDE_BG,
                    COLOR_VERDE_FG
            );
        } else {
            actualizarEstadoBadge(
                    "NO COINCIDEN - Los pixeles recuperados difieren",
                    COLOR_ROJO_BG,
                    COLOR_ROJO_FG
            );
        }
    }

    /** Descarta la imagen recuperada y conserva los datos de la original. */
    public void olvidarRecuperada() {
        imagenRecuperadaActual = null;
        hashRecuperadaActual = "";
        hashRecuperadaField.setText("");
        cargarOriginalBtn.setVisible(false);

        actualizarEstadoBadge(
                imagenOriginalActual != null
                        ? "SHA-256 original calculado. Listo para cifrar."
                        : "Sin imagen cargada",
                COLOR_NEUTRO_BG,
                COLOR_NEUTRO_FG
        );
    }

    public void limpiar() {
        imagenOriginalActual = null;
        imagenRecuperadaActual = null;
        hashOriginalActual = "";
        hashRecuperadaActual = "";

        archivoValue.setText("-");
        formatoValue.setText("-");
        dimensionesValue.setText("-");
        pixelesValue.setText("-");
        tamanoArchivoValue.setText("-");
        bytesRGBAValue.setText("-");
        hashOriginalField.setText("");
        hashRecuperadaField.setText("");
        cargarOriginalBtn.setVisible(false);

        actualizarEstadoBadge(
                "Sin imagen cargada",
                COLOR_NEUTRO_BG,
                COLOR_NEUTRO_FG
        );
    }

    public String getHashOriginalActual() {
        return hashOriginalActual;
    }

    public String getHashRecuperadaActual() {
        return hashRecuperadaActual;
    }

    private void seleccionarOriginalParaComparar() {
        JFileChooser selector = new JFileChooser();
        selector.setDialogTitle("Selecciona la imagen original para comparar SHA-256");
        selector.setFileFilter(ImageManager.crearFiltroImagenes());
        selector.setAcceptAllFileFilterUsed(false);

        if (selector.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File archivo = selector.getSelectedFile();
        try {
            BufferedImage original = ImageManager.loadImage(archivo);
            mostrarImagenOriginal(original, archivo);
            if (onOriginalCargada != null) {
                onOriginalCargada.accept(original, archivo);
            }
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(
                    this,
                    "No se pudo validar la imagen original:\n" + ex.getMessage(),
                    "Error de formato",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    private JPanel crearPanelInformacion() {
        JPanel panel = new JPanel(new GridBagLayout());
        Tema.tarjeta(panel, "Información de la imagen");

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 0, 3, 12);
        gbc.anchor = GridBagConstraints.WEST;

        agregarFilaInfo(panel, gbc, 0, "Archivo", archivoValue, 0);
        agregarFilaInfo(panel, gbc, 0, "Formato", formatoValue, 2);
        agregarFilaInfo(panel, gbc, 1, "Dimensiones", dimensionesValue, 0);
        agregarFilaInfo(panel, gbc, 1, "Píxeles", pixelesValue, 2);
        agregarFilaInfo(panel, gbc, 2, "Tamaño", tamanoArchivoValue, 0);
        agregarFilaInfo(panel, gbc, 2, "Bytes RGBA", bytesRGBAValue, 2);
        agregarRelleno(panel, 3);

        return panel;
    }

    private void agregarFilaInfo(
            JPanel panel,
            GridBagConstraints gbc,
            int fila,
            String etiqueta,
            JLabel valor,
            int colBase
    ) {
        gbc.gridy = fila;
        gbc.gridx = colBase;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(Tema.rotulo(etiqueta), gbc);

        gbc.gridx = colBase + 1;
        gbc.weightx = 0.5;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        // Ancho fijo de partida: un nombre largo se recorta y no descuadra la tarjeta.
        valor.setPreferredSize(new Dimension(90, 18));
        valor.setMinimumSize(new Dimension(60, 18));
        valor.setFont(Tema.seminegrita(13f));
        valor.addPropertyChangeListener("text", e -> valor.setToolTipText(valor.getText()));
        panel.add(valor, gbc);
    }

    private JPanel crearPanelHashes() {
        JPanel panel = new JPanel(new GridBagLayout());
        Tema.tarjeta(panel, "Integridad (SHA-256 de los píxeles RGBA)");

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 0, 3, 10);
        gbc.anchor = GridBagConstraints.WEST;

        gbc.gridy = 0;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(Tema.rotulo("Original"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(hashOriginalField, gbc);

        gbc.gridy = 1;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(Tema.rotulo("Recuperada"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(hashRecuperadaField, gbc);

        JPanel barraEstado = new JPanel(new BorderLayout(8, 0));
        barraEstado.setOpaque(false);
        barraEstado.add(estadoBadge, BorderLayout.CENTER);
        barraEstado.add(cargarOriginalBtn, BorderLayout.EAST);

        gbc.gridy = 2;
        gbc.gridx = 0;
        gbc.gridwidth = 2;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(barraEstado, gbc);
        agregarRelleno(panel, 3);

        return panel;
    }

    /** Fila vacia que empuja el contenido hacia arriba de la tarjeta. */
    private static void agregarRelleno(JPanel panel, int fila) {
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.gridy = fila;
        gbc.weighty = 1;
        panel.add(Box.createGlue(), gbc);
    }

    private void actualizarEstadoBadge(String texto, Color fondo, Color textoColor) {
        estadoBadge.setText(texto);
        estadoBadge.setBackground(fondo);
        estadoBadge.setForeground(textoColor);
    }

    private static JTextField crearCampoHash() {
        JTextField campo = new JTextField(16);
        campo.setEditable(false);
        campo.setFont(Tema.mono(12f));
        campo.setMinimumSize(new Dimension(160, 28));
        Tema.campo(campo);
        return campo;
    }
}
