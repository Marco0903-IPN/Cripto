import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.io.File;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.SecretKey;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.border.TitledBorder;
import javax.swing.filechooser.FileNameExtensionFilter;

public class KeyPanel extends JPanel {

    private static final Color COLOR_NEUTRO_BG = new Color(241, 245, 249);
    private static final Color COLOR_NEUTRO_FG = new Color(51, 65, 85);
    private static final Color COLOR_AMBAR_BG = new Color(254, 243, 199);
    private static final Color COLOR_AMBAR_FG = new Color(146, 64, 14);
    private static final Color COLOR_VERDE_BG = new Color(220, 252, 231);
    private static final Color COLOR_VERDE_FG = new Color(22, 101, 52);
    private static final Color COLOR_ROJO_BG = new Color(254, 226, 226);
    private static final Color COLOR_ROJO_FG = new Color(153, 27, 27);

    // ==========================================
    // CONTROLES HILL 2x2
    // ==========================================

    private final JTextField[][] hillCamposK = new JTextField[2][2];
    private final JTextField[][] hillCamposInv = new JTextField[2][2];
    private final JLabel hillDetLabel = new JLabel("det(K) mod 256: -");
    private final JLabel hillMcdLabel = new JLabel("MCD(det(K), 256): -");
    private final JButton generarHillBtn = new JButton("Generar matriz 2×2");
    private final JButton validarHillBtn = new JButton("Validar matriz K");

    // ==========================================
    // CONTROLES RSA (.KEY)
    // ==========================================

    private final JComboBox<Integer> rsaBitsCombo = new JComboBox<>(new Integer[]{2048, 1024, 4096});
    private final JTextField rsaPublicaField = crearCampoMonospace(false);
    private final JTextField rsaPrivadaField = crearCampoMonospace(false);
    private final JButton generarRsaBtn = new JButton("Generar par .key");
    private final JButton cargarPubRsaBtn = new JButton("Cargar pública (.key)");
    private final JButton cargarPrivRsaBtn = new JButton("Cargar privada (.key)");
    private final JButton validarParRsaBtn = new JButton("Validar par RSA");

    // ==========================================
    // CONTROLES PARAMETROS ACTIVOS (SALT, IV, LLAVES)
    // ==========================================

    private final JLabel algoritmoActivoValue = new JLabel("AES");
    private final JLabel modoActivoValue = new JLabel("ECB");
    private final JTextField saltHexField = crearCampoMonospace(false);
    private final JTextField ivHexField = crearCampoMonospace(true);
    private final JTextField claveSimetricaField = crearCampoMonospace(true);
    private final JButton generarSaltIvBtn = new JButton("Generar salt e IV");
    private final JButton generarClaveSimBtn = new JButton("Generar o validar clave");
    private final JLabel estadoBadge = new Tema.Insignia("Listo para configurar o validar llaves");

    // ==========================================
    // ESTADO INTERNO EN MEMORIA
    // ==========================================

    private String algoritmoActual = "AES";
    private String modoActual = "ECB";

    private int[][] matrizHillActual;
    private int[][] matrizInversaHillActual;

    private PublicKey llavePublicaRSA;
    private PrivateKey llavePrivadaRSA;
    private File archivoPublicaRSA;
    private File archivoPrivadaRSA;

    private byte[] saltActual;
    private byte[] ivActual;
    private SecretKey claveSimetricaActual;

    public KeyPanel() {
        setLayout(new BorderLayout(0, 12));
        setOpaque(false);

        JPanel modulos = new JPanel(new GridLayout(1, 2, 12, 0));
        modulos.setOpaque(false);
        modulos.add(crearPanelHill());
        modulos.add(crearPanelRSA());

        add(modulos, BorderLayout.CENTER);
        add(crearPanelParametrosActivos(), BorderLayout.SOUTH);

        aplicarEstilo();
        inicializarValoresPorDefecto();
        registrarEventos();
    }

    // ==========================================
    // 1. CONSTRUCCION DE SUBPANELES
    // ==========================================

    private JPanel crearPanelHill() {
        JPanel panel = new JPanel(new BorderLayout(10, 8));
        Tema.tarjeta(panel, "Hill: matriz 2×2 en Z_256");

        JPanel matricesGrid = new JPanel(new GridLayout(1, 2, 16, 0));

        // Subpanel Matriz K
        JPanel panelK = new JPanel(new GridLayout(2, 2, 6, 6));
        panelK.setBorder(new TitledBorder(BorderFactory.createEmptyBorder(), "Clave K (0 a 255)"));
        for (int i = 0; i < 2; i++) {
            for (int j = 0; j < 2; j++) {
                JTextField tf = crearCampoMonospace(true);
                tf.setHorizontalAlignment(JTextField.CENTER);
                tf.setToolTipText("Elemento K[" + i + "][" + j + "] en Z_256 (0..255)");
                hillCamposK[i][j] = tf;
                panelK.add(tf);
            }
        }

        // Subpanel Matriz Inversa K^-1
        JPanel panelInv = new JPanel(new GridLayout(2, 2, 6, 6));
        panelInv.setBorder(new TitledBorder(BorderFactory.createEmptyBorder(), "Inversa K⁻¹ (mod 256)"));
        for (int i = 0; i < 2; i++) {
            for (int j = 0; j < 2; j++) {
                JTextField tf = crearCampoMonospace(false);
                tf.setHorizontalAlignment(JTextField.CENTER);
                hillCamposInv[i][j] = tf;
                panelInv.add(tf);
            }
        }

        matricesGrid.add(panelK);
        matricesGrid.add(panelInv);

        // Barra inferior de informacion y botones Hill
        JPanel barraInferior = new JPanel(new BorderLayout(0, 8));
        JPanel infoDetPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 2));
        hillDetLabel.setFont(Tema.seminegrita(13f));
        hillMcdLabel.setFont(Tema.seminegrita(13f));
        hillDetLabel.setBorder(Tema.margen(0, 0, 0, 18));
        infoDetPanel.add(hillDetLabel);
        infoDetPanel.add(hillMcdLabel);

        JPanel botonesPanel = new JPanel(new GridLayout(1, 2, 8, 0));
        botonesPanel.add(generarHillBtn);
        botonesPanel.add(validarHillBtn);

        barraInferior.add(infoDetPanel, BorderLayout.NORTH);
        barraInferior.add(botonesPanel, BorderLayout.SOUTH);

        panel.add(matricesGrid, BorderLayout.CENTER);
        panel.add(barraInferior, BorderLayout.SOUTH);

        return panel;
    }

    private JPanel crearPanelRSA() {
        JPanel panel = new JPanel(new GridBagLayout());
        Tema.tarjeta(panel, "RSA: archivos .key");

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.anchor = GridBagConstraints.WEST;

        // Fila 0: Llave Publica
        gbc.gridy = 0;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(Tema.rotulo("Pública"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        rsaPublicaField.setText("Sin llave publica cargada");
        panel.add(rsaPublicaField, gbc);

        // Fila 1: Llave Privada
        gbc.gridy = 1;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(Tema.rotulo("Privada"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        rsaPrivadaField.setText("Sin llave privada cargada");
        panel.add(rsaPrivadaField, gbc);

        // Fila 2: Controles RSA
        JPanel generarRsa = new JPanel(new BorderLayout(8, 0));
        JPanel bitsPanel = new JPanel(new BorderLayout(6, 0));
        bitsPanel.add(Tema.rotulo("Bits"), BorderLayout.WEST);
        rsaBitsCombo.setPreferredSize(new java.awt.Dimension(86, 32));
        bitsPanel.add(rsaBitsCombo, BorderLayout.CENTER);
        generarRsa.add(bitsPanel, BorderLayout.WEST);
        generarRsa.add(generarRsaBtn, BorderLayout.CENTER);

        JPanel cargarRsa = new JPanel(new GridLayout(1, 2, 8, 0));
        cargarRsa.add(cargarPubRsaBtn);
        cargarRsa.add(cargarPrivRsaBtn);

        JPanel accionesRsa = new JPanel(new GridLayout(3, 1, 0, 8));
        accionesRsa.add(generarRsa);
        accionesRsa.add(cargarRsa);
        accionesRsa.add(validarParRsaBtn);

        gbc.gridy = 2;
        gbc.gridx = 0;
        gbc.gridwidth = 2;
        gbc.weighty = 1;
        gbc.anchor = GridBagConstraints.SOUTH;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(accionesRsa, gbc);

        return panel;
    }

    private JPanel crearPanelParametrosActivos() {
        JPanel panel = new JPanel(new GridBagLayout());
        Tema.tarjeta(panel, "Parámetros activos");

        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 6, 4, 6);
        gbc.anchor = GridBagConstraints.WEST;

        // Fila 0: Algoritmo y Modo activos
        JPanel contextoPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        algoritmoActivoValue.setFont(Tema.seminegrita(13f));
        modoActivoValue.setFont(Tema.seminegrita(13f));
        algoritmoActivoValue.setBorder(Tema.margen(0, 6, 0, 22));
        modoActivoValue.setBorder(Tema.margen(0, 6, 0, 0));
        contextoPanel.add(Tema.rotulo("Algoritmo"));
        contextoPanel.add(algoritmoActivoValue);
        contextoPanel.add(Tema.rotulo("Modo"));
        contextoPanel.add(modoActivoValue);

        gbc.gridy = 0;
        gbc.gridx = 0;
        gbc.gridwidth = 3;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(contextoPanel, gbc);

        // Fila 1: Salt (Hex)
        gbc.gridwidth = 1;
        gbc.gridy = 1;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(Tema.rotulo("Salt (16 bytes, hex)"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(saltHexField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(generarSaltIvBtn, gbc);

        // Fila 2: Vector IV (Hex)
        gbc.gridy = 2;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(Tema.rotulo("Vector IV (hex)"), gbc);

        gbc.gridx = 1;
        gbc.gridwidth = 2;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(ivHexField, gbc);

        // Fila 3: Clave Simetrica (AES/DES)
        gbc.gridwidth = 1;
        gbc.gridy = 3;
        gbc.gridx = 0;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(Tema.rotulo("Clave AES/DES (hex)"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        claveSimetricaField.setToolTipText("AES: 32/48/64 hex (128/192/256 bits) | DES: 16 hex (64 bits, valida debiles/semi-debiles)");
        panel.add(claveSimetricaField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0;
        gbc.fill = GridBagConstraints.NONE;
        panel.add(generarClaveSimBtn, gbc);

        // Fila 4: Badge de estado
        actualizarEstadoBadge("Parametros listos para operar", COLOR_NEUTRO_BG, COLOR_NEUTRO_FG);

        gbc.gridy = 4;
        gbc.gridx = 0;
        gbc.gridwidth = 3;
        gbc.weightx = 1.0;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        panel.add(estadoBadge, gbc);

        return panel;
    }

    private void aplicarEstilo() {
        Tema.transparentar(this);

        Tema.primario(generarHillBtn);
        Tema.primario(generarRsaBtn);
        Tema.primario(generarClaveSimBtn);
        for (JButton boton : new JButton[]{
            validarHillBtn, cargarPubRsaBtn, cargarPrivRsaBtn, validarParRsaBtn, generarSaltIvBtn
        }) {
            Tema.secundario(boton);
        }

        Tema.combo(rsaBitsCombo);

        for (JTextField[][] matriz : new JTextField[][][]{hillCamposK, hillCamposInv}) {
            for (JTextField[] fila : matriz) {
                for (JTextField campo : fila) {
                    campo.setFont(Tema.mono(16f));
                    Tema.campo(campo);
                }
            }
        }

        for (JTextField campo : new JTextField[]{
            rsaPublicaField, rsaPrivadaField, saltHexField, ivHexField, claveSimetricaField
        }) {
            Tema.campo(campo);
        }
    }

    // ==========================================
    // 2. INICIALIZACION Y EVENTOS
    // ==========================================

    private void inicializarValoresPorDefecto() {
        int[][] inicial = HillManager.generarMatrizAleatoria();
        mostrarMatrizHillEnCampos(inicial);
        validarYActualizarHill(false);

        saltActual = AESManager.generarSalt();
        ivActual = AESManager.generarIV();
        saltHexField.setText(formatearHex(saltActual));
        ivHexField.setText(formatearHex(ivActual));
    }

    private void registrarEventos() {
        generarHillBtn.addActionListener(e -> {
            int[][] nueva = HillManager.generarMatrizAleatoria();
            mostrarMatrizHillEnCampos(nueva);
            validarYActualizarHill(true);
        });

        validarHillBtn.addActionListener(e -> validarYActualizarHill(true));

        generarRsaBtn.addActionListener(e -> generarParLlavesRSA());
        cargarPubRsaBtn.addActionListener(e -> cargarLlavePublicaRSA());
        cargarPrivRsaBtn.addActionListener(e -> cargarLlavePrivadaRSA());
        validarParRsaBtn.addActionListener(e -> validarParRSA());

        generarSaltIvBtn.addActionListener(e -> generarNuevosSaltYIv());
        generarClaveSimBtn.addActionListener(e -> generarOValidarClaveSimetrica());
    }

    // ==========================================
    // 3. LOGICA DE HILL 2x2
    // ==========================================

    private void mostrarMatrizHillEnCampos(int[][] matriz) {
        for (int i = 0; i < 2; i++) {
            for (int j = 0; j < 2; j++) {
                hillCamposK[i][j].setText(String.valueOf(matriz[i][j]));
            }
        }
    }

    private void mostrarMatrizInversaEnCampos(int[][] inversa) {
        for (int i = 0; i < 2; i++) {
            for (int j = 0; j < 2; j++) {
                hillCamposInv[i][j].setText(
                        inversa != null ? String.valueOf(inversa[i][j]) : "-"
                );
            }
        }
    }

    public boolean validarYActualizarHill(boolean actualizarBadgeGlobal) {
        try {
            int[][] candidata = leerMatrizHillDesdeCampos();
            HillManager.InfoMatrizHill info = HillManager.analizarMatriz(candidata);

            hillDetLabel.setText("det(K) mod 256: " + info.determinante());
            hillMcdLabel.setText("MCD(det(K), 256): " + info.mcd());

            if (info.invertible()) {
                this.matrizHillActual = info.matriz();
                this.matrizInversaHillActual = info.matrizInversa();
                mostrarMatrizInversaEnCampos(info.matrizInversa());

                if (actualizarBadgeGlobal) {
                    actualizarEstadoBadge(
                            "Hill " + info.mensaje(),
                            COLOR_VERDE_BG,
                            COLOR_VERDE_FG
                    );
                }
                return true;
            } else {
                this.matrizHillActual = null;
                this.matrizInversaHillActual = null;
                mostrarMatrizInversaEnCampos(null);

                if (actualizarBadgeGlobal) {
                    actualizarEstadoBadge(
                            "Hill " + info.mensaje(),
                            COLOR_ROJO_BG,
                            COLOR_ROJO_FG
                    );
                }
                return false;
            }
        } catch (Exception ex) {
            this.matrizHillActual = null;
            this.matrizInversaHillActual = null;
            mostrarMatrizInversaEnCampos(null);
            hillDetLabel.setText("det(K) mod 256: Error");
            hillMcdLabel.setText("MCD(det(K), 256): Error");

            if (actualizarBadgeGlobal) {
                actualizarEstadoBadge(
                        "Error en matriz Hill: " + ex.getMessage(),
                        COLOR_ROJO_BG,
                        COLOR_ROJO_FG
                );
            }
            return false;
        }
    }

    private int[][] leerMatrizHillDesdeCampos() {
        int[][] matriz = new int[2][2];
        for (int i = 0; i < 2; i++) {
            for (int j = 0; j < 2; j++) {
                String texto = hillCamposK[i][j].getText().trim();
                if (texto.isEmpty()) {
                    throw new IllegalArgumentException("Todos los campos de la matriz K son obligatorios.");
                }
                int valor;
                try {
                    valor = Integer.parseInt(texto);
                } catch (NumberFormatException nfe) {
                    throw new IllegalArgumentException("Valor no numerico en K[" + i + "][" + j + "]: " + texto);
                }
                if (valor < 0 || valor >= HillManager.MODULO) {
                    throw new IllegalArgumentException(
                            "El valor K[" + i + "][" + j + "] = " + valor + " debe estar entre 0 y 255."
                    );
                }
                matriz[i][j] = valor;
            }
        }
        return matriz;
    }

    // ==========================================
    // 4. LOGICA DE LLAVES RSA (.KEY)
    // ==========================================

    private void generarParLlavesRSA() {
        JFileChooser selector = new JFileChooser();
        selector.setDialogTitle("Guardar par de llaves RSA (.key)");
        selector.setSelectedFile(new File("llave_rsa"));

        if (selector.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File seleccionado = selector.getSelectedFile();
        String baseNombre = seleccionado.getName();
        int punto = baseNombre.lastIndexOf('.');
        if (punto > 0) {
            baseNombre = baseNombre.substring(0, punto);
        }

        File directorio = seleccionado.getAbsoluteFile().getParentFile();
        File pubFile = new File(directorio, baseNombre + "_publica.key");
        File privFile = new File(directorio, baseNombre + "_privada.key");

        int bits = (Integer) rsaBitsCombo.getSelectedItem();

        try {
            KeyPair par = RSAManager.generarYGuardarParLlaves(bits, pubFile, privFile);
            this.llavePublicaRSA = par.getPublic();
            this.llavePrivadaRSA = par.getPrivate();
            this.archivoPublicaRSA = pubFile;
            this.archivoPrivadaRSA = privFile;

            rsaPublicaField.setText(pubFile.getName() + " | " + RSAManager.obtenerResumenLlave(llavePublicaRSA));
            rsaPublicaField.setCaretPosition(0);
            rsaPublicaField.setToolTipText(rsaPublicaField.getText());
            rsaPrivadaField.setText(privFile.getName() + " | " + RSAManager.obtenerResumenLlave(llavePrivadaRSA));
            rsaPrivadaField.setCaretPosition(0);
            rsaPrivadaField.setToolTipText(rsaPrivadaField.getText());

            actualizarEstadoBadge(
                    "Par RSA-" + bits + " generado y validado: " + pubFile.getName() + " / " + privFile.getName(),
                    COLOR_VERDE_BG,
                    COLOR_VERDE_FG
            );
        } catch (Exception ex) {
            actualizarEstadoBadge(
                    "Error al generar par RSA: " + ex.getMessage(),
                    COLOR_ROJO_BG,
                    COLOR_ROJO_FG
            );
            JOptionPane.showMessageDialog(
                    this,
                    "No se pudo generar el par RSA:\n" + ex.getMessage(),
                    "Error RSA",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    private void cargarLlavePublicaRSA() {
        JFileChooser selector = new JFileChooser();
        selector.setDialogTitle("Seleccionar llave publica RSA (.key)");
        selector.setFileFilter(new FileNameExtensionFilter("Llave RSA (*.key)", "key"));

        if (selector.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File archivo = selector.getSelectedFile();
        try {
            PublicKey pub = RSAManager.cargarLlavePublica(archivo);
            this.llavePublicaRSA = pub;
            this.archivoPublicaRSA = archivo;
            rsaPublicaField.setText(archivo.getName() + " | " + RSAManager.obtenerResumenLlave(pub));
            rsaPublicaField.setCaretPosition(0);
            rsaPublicaField.setToolTipText(rsaPublicaField.getText());

            if (llavePrivadaRSA != null) {
                validarParRSA();
            } else {
                actualizarEstadoBadge(
                        "Llave publica RSA cargada y validada: " + archivo.getName(),
                        COLOR_VERDE_BG,
                        COLOR_VERDE_FG
                );
            }
        } catch (Exception ex) {
            actualizarEstadoBadge(
                    "Llave publica RSA invalida: " + ex.getMessage(),
                    COLOR_ROJO_BG,
                    COLOR_ROJO_FG
            );
            JOptionPane.showMessageDialog(
                    this,
                    "Error al cargar la llave publica:\n" + ex.getMessage(),
                    "Error RSA",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    private void cargarLlavePrivadaRSA() {
        JFileChooser selector = new JFileChooser();
        selector.setDialogTitle("Seleccionar llave privada RSA (.key)");
        selector.setFileFilter(new FileNameExtensionFilter("Llave RSA (*.key)", "key"));

        if (selector.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File archivo = selector.getSelectedFile();
        try {
            PrivateKey priv = RSAManager.cargarLlavePrivada(archivo);
            this.llavePrivadaRSA = priv;
            this.archivoPrivadaRSA = archivo;
            rsaPrivadaField.setText(archivo.getName() + " | " + RSAManager.obtenerResumenLlave(priv));
            rsaPrivadaField.setCaretPosition(0);
            rsaPrivadaField.setToolTipText(rsaPrivadaField.getText());

            if (llavePublicaRSA != null) {
                validarParRSA();
            } else {
                actualizarEstadoBadge(
                        "Llave privada RSA cargada y validada: " + archivo.getName(),
                        COLOR_VERDE_BG,
                        COLOR_VERDE_FG
                );
            }
        } catch (Exception ex) {
            actualizarEstadoBadge(
                    "Llave privada RSA invalida: " + ex.getMessage(),
                    COLOR_ROJO_BG,
                    COLOR_ROJO_FG
            );
            JOptionPane.showMessageDialog(
                    this,
                    "Error al cargar la llave privada:\n" + ex.getMessage(),
                    "Error RSA",
                    JOptionPane.ERROR_MESSAGE
            );
        }
    }

    public boolean validarParRSA() {
        if (llavePublicaRSA == null && llavePrivadaRSA == null) {
            actualizarEstadoBadge(
                    "No hay llaves RSA cargadas para validar.",
                    COLOR_AMBAR_BG,
                    COLOR_AMBAR_FG
            );
            return false;
        }

        try {
            if (llavePublicaRSA != null && llavePrivadaRSA == null) {
                RSAManager.validarLlavePublica(llavePublicaRSA);
                actualizarEstadoBadge(
                        "Llave publica RSA valida (lista para cifrar).",
                        COLOR_VERDE_BG,
                        COLOR_VERDE_FG
                );
                return true;
            }

            if (llavePrivadaRSA != null && llavePublicaRSA == null) {
                RSAManager.validarLlavePrivada(llavePrivadaRSA);
                actualizarEstadoBadge(
                        "Llave privada RSA valida (lista para descifrar).",
                        COLOR_VERDE_BG,
                        COLOR_VERDE_FG
                );
                return true;
            }

            RSAManager.validarParLlaves(llavePublicaRSA, llavePrivadaRSA);
            actualizarEstadoBadge(
                    "Par de llaves RSA verificado: Publica y Privada corresponden exactamente.",
                    COLOR_VERDE_BG,
                    COLOR_VERDE_FG
            );
            return true;
        } catch (Exception ex) {
            actualizarEstadoBadge(
                    "Validacion RSA fallida: " + ex.getMessage(),
                    COLOR_ROJO_BG,
                    COLOR_ROJO_FG
            );
            return false;
        }
    }

    // ==========================================
    // 5. PARAMETROS ACTIVOS (SALT, IV, AES, DES)
    // ==========================================

    private void generarNuevosSaltYIv() {
        this.saltActual = AESManager.generarSalt();
        saltHexField.setText(formatearHex(saltActual));

        if ("RSA".equalsIgnoreCase(algoritmoActual) || "ECB".equalsIgnoreCase(modoActual)) {
            this.ivActual = null;
            ivHexField.setText("");
            ivHexField.setEnabled(false);
            actualizarEstadoBadge(
                    "Salt generado (16 bytes). El modo/algoritmo actual no usa IV.",
                    COLOR_NEUTRO_BG,
                    COLOR_NEUTRO_FG
            );
            return;
        }

        ivHexField.setEnabled(true);
        switch (algoritmoActual.toUpperCase()) {
            case "DES" -> this.ivActual = DESManager.generarIV();
            case "HILL" -> this.ivActual = HillManager.generarIV();
            default -> this.ivActual = AESManager.generarIV();
        }
        ivHexField.setText(formatearHex(ivActual));

        actualizarEstadoBadge(
                "Salt (16B) e IV (" + ivActual.length + "B) generados para " + algoritmoActual + "-" + modoActual + ".",
                COLOR_VERDE_BG,
                COLOR_VERDE_FG
        );
    }

    private void generarOValidarClaveSimetrica() {
        String textoHex = claveSimetricaField.getText().trim();
        try {
            if ("DES".equalsIgnoreCase(algoritmoActual)) {
                if (textoHex.isEmpty()) {
                    SecretKey clave = DESManager.generarClaveAleatoria();
                    this.claveSimetricaActual = clave;
                    byte[] enc = clave.getEncoded();
                    claveSimetricaField.setText(formatearHex(enc));
                    Arrays.fill(enc, (byte) 0);
                    actualizarEstadoBadge(
                            "Clave DES (64 bits) generada y validada (no debil / no semi-debil).",
                            COLOR_VERDE_BG,
                            COLOR_VERDE_FG
                    );
                } else {
                    SecretKey clave = DESManager.construirClaveDesdeHex(textoHex);
                    this.claveSimetricaActual = clave;
                    actualizarEstadoBadge(
                            "Clave DES valida: " + DESManager.obtenerResumenClave(clave),
                            COLOR_VERDE_BG,
                            COLOR_VERDE_FG
                    );
                }
            } else {
                // Por defecto AES-256 si no se especifica otra longitud
                if (textoHex.isEmpty()) {
                    SecretKey clave = AESManager.generarClaveAleatoria(256);
                    this.claveSimetricaActual = clave;
                    byte[] enc = clave.getEncoded();
                    claveSimetricaField.setText(formatearHex(enc));
                    Arrays.fill(enc, (byte) 0);
                    actualizarEstadoBadge(
                            "Clave AES-256 (32 bytes) generada y validada correctamente.",
                            COLOR_VERDE_BG,
                            COLOR_VERDE_FG
                    );
                } else {
                    SecretKey clave = AESManager.construirClaveDesdeHex(textoHex);
                    this.claveSimetricaActual = clave;
                    actualizarEstadoBadge(
                            "Clave AES valida: " + AESManager.obtenerResumenClave(clave),
                            COLOR_VERDE_BG,
                            COLOR_VERDE_FG
                    );
                }
            }
        } catch (Exception ex) {
            this.claveSimetricaActual = null;
            actualizarEstadoBadge(
                    "Clave invalida: " + ex.getMessage(),
                    COLOR_ROJO_BG,
                    COLOR_ROJO_FG
            );
        }
    }

    // ==========================================
    // 6. SINCRONIZACION CON MAIN Y GETTERS
    // ==========================================

    public void actualizarContextoAlgoritmo(String algoritmo, String modo) {
        if (algoritmo != null) {
            this.algoritmoActual = algoritmo.toUpperCase();
            algoritmoActivoValue.setText(this.algoritmoActual);
        }
        if (modo != null) {
            this.modoActual = "RSA".equals(this.algoritmoActual) ? "DIRECTO" : modo.toUpperCase();
            modoActivoValue.setText(this.modoActual);
        }

        boolean usaIv = !"RSA".equals(this.algoritmoActual) && !"ECB".equals(this.modoActual);
        ivHexField.setEnabled(usaIv);
        if (!usaIv) {
            ivHexField.setText("");
        }
    }

    public void mostrarParametrosOperacion(
            String algoritmo,
            String modo,
            byte[] salt,
            byte[] iv,
            int[][] matrizHill,
            String mensajeEstado,
            boolean exito
    ) {
        actualizarContextoAlgoritmo(algoritmo, modo);

        if (salt != null && salt.length > 0) {
            this.saltActual = Arrays.copyOf(salt, salt.length);
            saltHexField.setText(formatearHex(this.saltActual));
        } else {
            this.saltActual = null;
            saltHexField.setText("-");
        }

        if (iv != null && iv.length > 0) {
            this.ivActual = Arrays.copyOf(iv, iv.length);
            ivHexField.setText(formatearHex(this.ivActual));
        } else {
            this.ivActual = null;
            ivHexField.setText("");
        }

        if (matrizHill != null) {
            mostrarMatrizHillEnCampos(matrizHill);
            validarYActualizarHill(false);
        }

        if (mensajeEstado != null && !mensajeEstado.isBlank()) {
            actualizarEstadoBadge(
                    mensajeEstado,
                    exito ? COLOR_VERDE_BG : COLOR_ROJO_BG,
                    exito ? COLOR_VERDE_FG : COLOR_ROJO_FG
            );
        }
    }

    public int[][] getMatrizHillActual() {
        return matrizHillActual != null ? HillManager.copiarMatriz(matrizHillActual) : null;
    }

    public int[][] getMatrizInversaHillActual() {
        return matrizInversaHillActual != null ? HillManager.copiarMatriz(matrizInversaHillActual) : null;
    }

    public PublicKey getLlavePublicaRSA() {
        return llavePublicaRSA;
    }

    public PrivateKey getLlavePrivadaRSA() {
        return llavePrivadaRSA;
    }

    public File getArchivoPublicaRSA() {
        return archivoPublicaRSA;
    }

    public File getArchivoPrivadaRSA() {
        return archivoPrivadaRSA;
    }

    public byte[] getSaltActual() {
        return saltActual != null ? Arrays.copyOf(saltActual, saltActual.length) : null;
    }

    public byte[] getIvActual() {
        String hex = ivHexField.getText().trim();
        if (hex.isEmpty() || !ivHexField.isEnabled()) {
            return ivActual != null ? Arrays.copyOf(ivActual, ivActual.length) : null;
        }
        return HexFormat.of().parseHex(hex.replaceAll("\\s+", ""));
    }

    public SecretKey getClaveSimetricaActual() {
        return claveSimetricaActual;
    }

    // ==========================================
    // 7. UTILIDADES VISUALES
    // ==========================================

    private void actualizarEstadoBadge(String texto, Color fondo, Color textoColor) {
        estadoBadge.setText(texto);
        estadoBadge.setBackground(fondo);
        estadoBadge.setForeground(textoColor);
    }

    private static JTextField crearCampoMonospace(boolean editable) {
        JTextField campo = new JTextField(8);
        campo.setEditable(editable);
        campo.setFont(Tema.mono(12f));
        return campo;
    }

    private static String formatearHex(byte[] datos) {
        if (datos == null || datos.length == 0) {
            return "-";
        }
        return HexFormat.of().withUpperCase().formatHex(datos);
    }
}
