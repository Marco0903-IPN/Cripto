import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.image.BufferedImage;
import java.io.File;
import java.io.IOException;
import java.util.function.BiConsumer;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.SwingConstants;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;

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
    private final JLabel estadoBadge = new JLabel("Sin validacion de hash", SwingConstants.CENTER);
    private final JButton cargarOriginalBtn = new JButton("Cargar original para comparar");

    private BufferedImage imagenOriginalActual;
    private BufferedImage imagenRecuperadaActual;
    private String hashOriginalActual = "";
    private String hashRecuperadaActual = "";
    private BiConsumer<BufferedImage, File> onOriginalCargada;

    public InfoHashPanel() {
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        add(crearPanelInformacion());
        add(crearPanelHashes());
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
        panel.setBorder(new TitledBorder("Informacion de la imagen"));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 8, 3, 8);
        gbc.anchor = GridBagConstraints.WEST;

        agregarFilaInfo(panel, gbc, 0, "Archivo:", archivoValue, 0);
        agregarFilaInfo(panel, gbc, 0, "Formato:", formatoValue, 2);
        agregarFilaInfo(panel, gbc, 1, "Dimensiones:", dimensionesValue, 0);
        agregarFilaInfo(panel, gbc, 1, "Pixeles:", pixelesValue, 2);
        agregarFilaInfo(panel, gbc, 2, "Tamano en archivo:", tamanoArchivoValue, 0);
        agregarFilaInfo(panel, gbc, 2, "Bytes RGBA:", bytesRGBAValue, 2);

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
        JLabel lbl = new JLabel(etiqueta);
        lbl.setFont(lbl.getFont().deriveFont(Font.BOLD));
        panel.add(lbl, gbc);

        gbc.gridx = colBase + 1;
        gbc.weightx = 0.5;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(valor, gbc);
    }

    private JPanel crearPanelHashes() {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(new TitledBorder("Validacion de integridad (SHA-256 sobre pixeles RGBA)"));

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 8, 4, 8);
        gbc.anchor = GridBagConstraints.WEST;

        gbc.gridy = 0;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(new JLabel("SHA-256 Original:"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(hashOriginalField, gbc);

        gbc.gridy = 1;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(new JLabel("SHA-256 Recuperada:"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(hashRecuperadaField, gbc);

        JPanel barraEstado = new JPanel(new BorderLayout(8, 0));
        estadoBadge.setOpaque(true);
        estadoBadge.setFont(estadoBadge.getFont().deriveFont(Font.BOLD));
        estadoBadge.setBorder(new EmptyBorder(6, 10, 6, 10));
        barraEstado.add(estadoBadge, BorderLayout.CENTER);
        barraEstado.add(cargarOriginalBtn, BorderLayout.EAST);

        gbc.gridy = 2;
        gbc.gridx = 0;
        gbc.gridwidth = 2;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(barraEstado, gbc);

        return panel;
    }

    private void actualizarEstadoBadge(String texto, Color fondo, Color textoColor) {
        estadoBadge.setText(texto);
        estadoBadge.setBackground(fondo);
        estadoBadge.setForeground(textoColor);
        estadoBadge.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(textoColor.brighter(), 1),
                new EmptyBorder(5, 10, 5, 10)
        ));
    }

    private static JTextField crearCampoHash() {
        JTextField campo = new JTextField();
        campo.setEditable(false);
        campo.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        campo.setBackground(Color.WHITE);
        return campo;
    }
}
