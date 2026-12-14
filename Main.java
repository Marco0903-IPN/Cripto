
import java.awt.*;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.awt.image.BufferedImage;
import java.io.File;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAKey;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;
import javax.crypto.SecretKey;
import javax.swing.*;
import javax.swing.event.AncestorEvent;
import javax.swing.event.AncestorListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.plaf.basic.BasicProgressBarUI;

public class Main extends JFrame {

    private static final String[] MODOS = {"ECB", "CBC", "CFB"};
    private static final String MODO_RSA = "N/A (OAEP)";

    private JComboBox<String> algoritmoBox;
    private JComboBox<String> modoBox;

    private JButton seleccionarButton;
    private JButton cifrarButton;
    private JButton descifrarButton;

    private VisorImagen visorOriginal;
    private VisorImagen visorCifrada;
    private VisorImagen visorDescifrada;

    private InfoHashPanel infoHashPanel;
    private KeyPanel keyPanel;

    private JLabel estadoLabel;
    private JProgressBar barraProgreso;

    private File imagenSeleccionada;
    private BufferedImage imagenActual;

    private String modoElegido = "ECB";
    private boolean ocupado;
    private Timer cronometro;

    public Main() {
        setTitle("ImageCrypt - Cifrador de imágenes");
        setIconImages(List.of(Tema.icono(16), Tema.icono(32), Tema.icono(64), Tema.icono(128)));
        setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                cerrar();
            }
        });

        construirInterfaz();

        Rectangle pantalla = GraphicsEnvironment
                .getLocalGraphicsEnvironment()
                .getMaximumWindowBounds();

        setMinimumSize(new Dimension(
                Math.min(1040, pantalla.width),
                Math.min(700, pantalla.height)
        ));
        setSize(
                Math.min(1320, pantalla.width),
                Math.min(940, pantalla.height)
        );
        setLocationRelativeTo(null);
    }

    // ==========================================
    // 1. CONSTRUIR INTERFAZ
    // ==========================================

    private void construirInterfaz() {

        JPanel principal = new JPanel(new BorderLayout());
        principal.setBackground(Tema.FONDO);

        principal.add(crearBarraSuperior(), BorderLayout.NORTH);

        // Los paneles de informacion/hashes y de llaves.
        infoHashPanel = new InfoHashPanel();
        keyPanel = new KeyPanel();

        JTabbedPane pestanas = new JTabbedPane();
        Tema.pestanas(pestanas);
        pestanas.addTab("Cifrar y comparar", crearVistaComparacion());

        Tema.PanelDesplazable contenedorLlaves =
                new Tema.PanelDesplazable(new BorderLayout());
        contenedorLlaves.setBackground(Tema.FONDO);
        contenedorLlaves.setBorder(Tema.margen(14, 14, 14, 14));
        contenedorLlaves.add(keyPanel, BorderLayout.NORTH);
        pestanas.addTab("Llaves y parámetros", Tema.desplazable(contenedorLlaves));

        principal.add(pestanas, BorderLayout.CENTER);
        principal.add(crearBarraEstado(), BorderLayout.SOUTH);

        setContentPane(principal);
        registrarEventos();
    }

    private JPanel crearBarraSuperior() {

        JPanel barra = new JPanel(new GridBagLayout());
        barra.setBackground(Tema.SUPERFICIE);
        barra.setBorder(Tema.margen(12, 18, 10, 18));

        JLabel titulo = new JLabel("ImageCrypt", new ImageIcon(Tema.icono(28)), SwingConstants.LEFT);
        titulo.setIconTextGap(10);
        titulo.setFont(Tema.titulo(22f));
        titulo.setForeground(Tema.TINTA);

        algoritmoBox = new JComboBox<>(
                new String[]{"AES", "DES", "HILL", "RSA"}
        );
        modoBox = new JComboBox<>(MODOS);
        Tema.combo(algoritmoBox);
        Tema.combo(modoBox);
        algoritmoBox.setPreferredSize(new Dimension(96, 34));
        modoBox.setPreferredSize(new Dimension(124, 34));

        seleccionarButton = new JButton("Seleccionar imagen");
        cifrarButton = new JButton("Cifrar imagen");
        descifrarButton = new JButton("Descifrar archivo");
        Tema.secundario(seleccionarButton);
        Tema.primario(cifrarButton);
        Tema.secundario(descifrarButton);

        JLabel algoritmoRotulo = Tema.rotulo("Algoritmo");
        algoritmoRotulo.setLabelFor(algoritmoBox);
        JLabel modoRotulo = Tema.rotulo("Modo");
        modoRotulo.setLabelFor(modoBox);

        GridBagConstraints g = new GridBagConstraints();
        g.gridy = 0;
        g.anchor = GridBagConstraints.WEST;

        g.insets = new Insets(0, 0, 0, 28);
        barra.add(titulo, g);

        g.insets = new Insets(0, 0, 0, 18);
        barra.add(seleccionarButton, g);

        g.insets = new Insets(0, 0, 0, 6);
        barra.add(algoritmoRotulo, g);
        g.insets = new Insets(0, 0, 0, 14);
        barra.add(algoritmoBox, g);

        g.insets = new Insets(0, 0, 0, 6);
        barra.add(modoRotulo, g);
        g.insets = new Insets(0, 0, 0, 14);
        barra.add(modoBox, g);

        g.insets = new Insets(0, 0, 0, 0);
        barra.add(cifrarButton, g);

        g.weightx = 1;
        g.anchor = GridBagConstraints.EAST;
        barra.add(descifrarButton, g);

        return barra;
    }

    private JPanel crearVistaComparacion() {

        visorOriginal = new VisorImagen(
                "Original",
                "Selecciona una imagen BMP, PNG, JPG o JPEG para comenzar"
        );
        visorCifrada = new VisorImagen(
                "Cifrada",
                "Aquí verás cómo queda la imagen al cifrarla"
        );
        visorDescifrada = new VisorImagen(
                "Descifrada",
                "Descifra un archivo .icrypt para comprobar que se recupera"
        );

        Mesa mesa = new Mesa();
        mesa.add(visorOriginal);
        mesa.add(visorCifrada);
        mesa.add(visorDescifrada);

        JPanel vista = new JPanel(new BorderLayout(0, 12));
        vista.setBackground(Tema.FONDO);
        vista.setBorder(Tema.margen(14, 14, 14, 14));
        vista.add(mesa, BorderLayout.CENTER);
        vista.add(infoHashPanel, BorderLayout.SOUTH);

        return vista;
    }

    private JPanel crearBarraEstado() {

        JPanel barra = new JPanel(new BorderLayout(12, 0));
        barra.setBackground(Tema.SUPERFICIE);
        barra.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, Tema.BORDE),
                Tema.margen(7, 18, 7, 18)
        ));

        estadoLabel = new JLabel("Listo. Selecciona una imagen o descifra un archivo.");
        estadoLabel.setForeground(Tema.TINTA_SUAVE);

        barraProgreso = new JProgressBar();
        barraProgreso.setUI(new BasicProgressBarUI());
        barraProgreso.setBorderPainted(false);
        barraProgreso.setForeground(Tema.ACENTO);
        barraProgreso.setBackground(Tema.ACENTO_SUAVE);
        barraProgreso.setVisible(false);

        // Reserva la altura de la barra para que la ventana no salte.
        JPanel hueco = new JPanel(new BorderLayout());
        hueco.setOpaque(false);
        hueco.setBorder(Tema.margen(6, 0, 6, 0));
        hueco.setPreferredSize(new Dimension(220, 18));
        hueco.add(barraProgreso, BorderLayout.CENTER);

        barra.add(estadoLabel, BorderLayout.CENTER);
        barra.add(hueco, BorderLayout.EAST);

        return barra;
    }

    private void registrarEventos() {

        seleccionarButton.addActionListener(e -> seleccionarImagen());
        cifrarButton.addActionListener(e -> cifrarImagen());
        descifrarButton.addActionListener(e -> descifrarImagen());

        algoritmoBox.addActionListener(e -> actualizarModos());

        modoBox.addActionListener(e -> {
            Object modo = modoBox.getSelectedItem();
            if (modo != null && !MODO_RSA.equals(modo)) {
                modoElegido = modo.toString();
                keyPanel.actualizarContextoAlgoritmo(algoritmoSeleccionado(), modoElegido);
            }
        });

        infoHashPanel.setOnOriginalCargada((imagen, archivo) -> {
            imagenActual = imagen;
            imagenSeleccionada = archivo;
            mostrarOriginal();
        });
    }

    private String algoritmoSeleccionado() {
        return String.valueOf(algoritmoBox.getSelectedItem());
    }

    /** RSA no usa modo de operacion: se muestra "N/A (OAEP)". */
    private void actualizarModos() {

        boolean esRSA = algoritmoSeleccionado().equals("RSA");
        String modoPrevio = modoElegido;

        if (esRSA) {
            modoBox.setModel(new DefaultComboBoxModel<>(new String[]{MODO_RSA}));
        } else {
            modoBox.setModel(new DefaultComboBoxModel<>(MODOS));
            modoBox.setSelectedItem(modoPrevio);
        }

        modoElegido = modoPrevio;
        modoBox.setEnabled(!esRSA && !ocupado);
        keyPanel.actualizarContextoAlgoritmo(algoritmoSeleccionado(), modoPrevio);
    }

    // ==========================================
    // 2. TAREAS EN SEGUNDO PLANO (SwingWorker)
    // ==========================================

    private <T> void ejecutar(
            String mensaje,
            Callable<T> tarea,
            Consumer<T> alTerminar,
            Consumer<Throwable> alFallar
    ) {
        setOcupado(true, mensaje);

        new SwingWorker<T, Void>() {
            @Override
            protected T doInBackground() throws Exception {
                return tarea.call();
            }

            @Override
            protected void done() {
                setOcupado(false, null);
                try {
                    alTerminar.accept(get());
                } catch (ExecutionException ex) {
                    alFallar.accept(ex.getCause());
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                    alFallar.accept(ex);
                } catch (RuntimeException ex) {
                    alFallar.accept(ex);
                }
            }
        }.execute();
    }

    private void setOcupado(boolean valor, String mensaje) {

        ocupado = valor;

        seleccionarButton.setEnabled(!valor);
        cifrarButton.setEnabled(!valor);
        descifrarButton.setEnabled(!valor);
        algoritmoBox.setEnabled(!valor);
        modoBox.setEnabled(!valor && !algoritmoSeleccionado().equals("RSA"));

        barraProgreso.setIndeterminate(valor);
        barraProgreso.setVisible(valor);
        setCursor(Cursor.getPredefinedCursor(valor ? Cursor.WAIT_CURSOR : Cursor.DEFAULT_CURSOR));

        if (cronometro != null) {
            cronometro.stop();
            cronometro = null;
        }

        if (valor) {
            long inicio = System.currentTimeMillis();
            estadoLabel.setText(mensaje);
            cronometro = new Timer(1000, e -> estadoLabel.setText(
                    mensaje + " " + (System.currentTimeMillis() - inicio) / 1000 + " s"
            ));
            cronometro.start();
        }
    }

    private void cerrar() {

        if (ocupado) {
            int opcion = JOptionPane.showConfirmDialog(
                    this,
                    "Hay una operación en curso. Si sales ahora, el archivo\n"
                    + "que se está escribiendo puede quedar incompleto.\n\n¿Salir de todos modos?",
                    "ImageCrypt",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.WARNING_MESSAGE
            );
            if (opcion != JOptionPane.YES_OPTION) {
                return;
            }
        }

        dispose();
        System.exit(0);
    }

    private void mostrarError(String estado, String titulo, String mensaje, Throwable ex) {

        estadoLabel.setText(estado);
        ex.printStackTrace();

        String detalle = ex instanceof OutOfMemoryError
                ? "No hay memoria suficiente para esta imagen. Prueba con una más pequeña."
                : ex.getMessage();

        JOptionPane.showMessageDialog(
                this,
                mensaje + "\n" + detalle,
                titulo,
                JOptionPane.ERROR_MESSAGE
        );
    }

    // ==========================================
    // 3. SELECCIONAR IMAGEN
    // ==========================================

    private void seleccionarImagen() {

        JFileChooser selector = new JFileChooser();
        selector.setFileFilter(ImageManager.crearFiltroImagenes());

        if (selector.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        cargarImagen(selector.getSelectedFile());
    }

    private void cargarImagen(File archivo) {

        try {
            BufferedImage imagen = ImageManager.loadImage(archivo);

            // Si solo hay una imagen descifrada, se conserva para compararla
            // con la original que se esta cargando.
            boolean soloDescifrada = imagenActual == null && visorDescifrada.tieneImagen();

            if (!soloDescifrada) {
                infoHashPanel.limpiar();
                visorCifrada.limpiar();
                visorDescifrada.limpiar();
            }

            infoHashPanel.mostrarImagenOriginal(imagen, archivo);

            imagenSeleccionada = archivo;
            imagenActual = imagen;
            mostrarOriginal();

            estadoLabel.setText("Imagen cargada correctamente.");

        } catch (Exception ex) {
            mostrarError(
                    "No se pudo cargar la imagen.",
                    "Error",
                    "Error al cargar la imagen:",
                    ex
            );
        }
    }

    private void mostrarOriginal() {
        visorOriginal.mostrar(
                imagenActual,
                imagenSeleccionada.getName() + ", "
                + imagenActual.getWidth() + " × " + imagenActual.getHeight() + " px",
                muestraPixeles(imagenActual)
        );
    }

    // ==========================================
    // 4. CIFRAR IMAGEN
    // ==========================================

    private void cifrarImagen() {

        if (imagenActual == null) {
            JOptionPane.showMessageDialog(
                    this,
                    "Primero debes seleccionar una imagen."
            );
            return;
        }

        // Obtener el algoritmo seleccionado.
        String algoritmo = algoritmoSeleccionado();

        // RSA utiliza un flujo independiente.
        if (algoritmo.equals("RSA")) {
            cifrarImagenRSA();
            return;
        }

        // AES, DES y HILL utilizan contraseña.
        char[] password = pedirPassword();

        if (password == null) {
            return;
        }

        String modo = modoElegido;

        File destino = elegirDestinoCrypt("imagen_cifrada.icrypt");

        if (destino == null) {
            Arrays.fill(password, '\0');
            return;
        }

        BufferedImage imagen = imagenActual;

        ejecutar(
                "Cifrando con " + algoritmo + "-" + modo + "…",
                () -> {
                    try {
                        return cifrarSimetrico(imagen, algoritmo, modo, password, destino);
                    } finally {
                        Arrays.fill(password, '\0');
                    }
                },
                r -> {
                    mostrarCifrado(r, algoritmo + " en modo " + modo);
                    keyPanel.mostrarParametrosOperacion(
                            algoritmo, modo, r.salt(), r.iv(), r.matrizHill(),
                            "Parámetros del último cifrado (" + algoritmo + "-" + modo + ")", true
                    );
                    estadoLabel.setText("Imagen cifrada correctamente.");

                    JOptionPane.showMessageDialog(
                            this,
                            "Cifrado completado.\n\n"
                            + "Algoritmo: " + algoritmo + "\n"
                            + "Modo: " + modo + "\n"
                            + "Autenticación: HMAC-SHA-256\n"
                            + "Bytes originales: " + r.bytesOriginales() + "\n"
                            + "Bytes cifrados: " + r.bytesCifrados() + "\n\n"
                            + "Archivo de cifrado: " + destino.getName() + "\n"
                            + "Imagen visual: " + r.archivoVisual().getName(),
                            "ImageCrypt",
                            JOptionPane.INFORMATION_MESSAGE
                    );
                },
                ex -> mostrarError("Error al cifrar.", "Error", "Error al cifrar la imagen:", ex)
        );
    }

    // Cifrar imagen con RSA
    private void cifrarImagenRSA() {

        PublicKey cargada = keyPanel.getLlavePublicaRSA();

        if (cargada != null) {
            File archivoLlave = keyPanel.getArchivoPublicaRSA();
            Object[] opciones = {"Usar esa llave", "Generar un par nuevo", "Cancelar"};

            int eleccion = JOptionPane.showOptionDialog(
                    this,
                    "Hay una llave pública cargada en «Llaves y parámetros»:\n"
                    + (archivoLlave != null ? archivoLlave.getName() : "llave en memoria")
                    + "\n\n¿Cifrar con ella o generar un par de llaves nuevo?",
                    "Llave RSA",
                    JOptionPane.DEFAULT_OPTION,
                    JOptionPane.QUESTION_MESSAGE,
                    null,
                    opciones,
                    opciones[0]
            );

            if (eleccion == 1) {
                cargada = null;
            } else if (eleccion != 0) {
                return;
            }
        }

        File destino = elegirDestinoCrypt("imagen_cifrada_RSA.icrypt");

        if (destino == null) {
            return;
        }

        PublicKey publica = cargada;
        BufferedImage imagen = imagenActual;

        ejecutar(
                "Cifrando con RSA…",
                () -> cifrarRSA(imagen, publica, destino),
                r -> {
                    mostrarCifrado(r, "RSA-" + r.bitsRSA() + " con OAEP");
                    keyPanel.mostrarParametrosOperacion(
                            "RSA", "ECB", null, null, null,
                            "RSA-" + r.bitsRSA() + " no usa salt ni IV", true
                    );
                    estadoLabel.setText("Cifrado RSA completado.");

                    String llaves = publica == null
                            ? "Llave pública: " + r.archivoPublica().getName() + "\n"
                            + "Llave privada: " + r.archivoPrivada().getName() + "\n"
                            : "Llave pública: la que cargaste (descifra con su llave privada)\n";

                    JOptionPane.showMessageDialog(
                            this,
                            "Cifrado RSA completado.\n\n"
                            + "Algoritmo: RSA-" + r.bitsRSA() + "\n"
                            + "Padding: OAEP-SHA256\n"
                            + "Bytes originales: " + r.bytesOriginales() + "\n"
                            + "Bytes cifrados: " + r.bytesCifrados() + "\n\n"
                            + "Archivo: " + destino.getName() + "\n"
                            + llaves
                            + "Imagen visual: " + r.archivoVisual().getName(),
                            "ImageCrypt - RSA",
                            JOptionPane.INFORMATION_MESSAGE
                    );
                },
                ex -> mostrarError("Error al cifrar con RSA.", "Error", "Error RSA:", ex)
        );
    }

    private void mostrarCifrado(ResultadoCifrado r, String detalle) {
        // Un cifrado nuevo deja obsoleta la imagen descifrada anterior.
        visorDescifrada.limpiar();
        infoHashPanel.olvidarRecuperada();
        visorCifrada.mostrar(r.vista(), detalle, r.muestraCifrada());
    }

    private char[] pedirPassword() {

        JPasswordField campoPassword = new JPasswordField(24);

        // Coloca el cursor en el campo al abrir el dialogo.
        campoPassword.addAncestorListener(new AncestorListener() {
            @Override
            public void ancestorAdded(AncestorEvent e) {
                SwingUtilities.invokeLater(campoPassword::requestFocusInWindow);
            }

            @Override
            public void ancestorRemoved(AncestorEvent e) {
            }

            @Override
            public void ancestorMoved(AncestorEvent e) {
            }
        });

        int opcion = JOptionPane.showConfirmDialog(
                this,
                campoPassword,
                "Introduce la contraseña",
                JOptionPane.OK_CANCEL_OPTION
        );

        if (opcion != JOptionPane.OK_OPTION) {
            return null;
        }

        char[] password = campoPassword.getPassword();

        if (password.length == 0) {
            JOptionPane.showMessageDialog(
                    this,
                    "La contraseña no puede estar vacía."
            );
            return null;
        }

        return password;
    }

    private File elegirDestinoCrypt(String nombreSugerido) {

        JFileChooser selector = new JFileChooser();
        selector.setSelectedFile(new File(nombreSugerido));
        selector.setFileFilter(
                new FileNameExtensionFilter("Archivo ImageCrypt", "icrypt")
        );

        if (selector.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return null;
        }

        File destino = selector.getSelectedFile();

        if (!destino.getName().toLowerCase().endsWith(".icrypt")) {
            destino = new File(destino.getAbsolutePath() + ".icrypt");
        }

        return destino;
    }

    // ==========================================
    // 5. DESCIFRAR IMAGEN
    // ==========================================

    private void descifrarImagen() {

        JFileChooser selector = new JFileChooser();
        selector.setFileFilter(
                new FileNameExtensionFilter("Archivos ImageCrypt", "icrypt")
        );

        if (selector.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File archivo = selector.getSelectedFile();

        visorDescifrada.limpiar();
        infoHashPanel.olvidarRecuperada();

        // El archivo se lee una sola vez.
        ejecutar(
                "Leyendo " + archivo.getName() + "…",
                () -> leerParaDescifrar(archivo),
                leido -> continuarDescifrado(archivo, leido),
                ex -> mostrarError("Error al leer el archivo.", "Error", "Error al leer el archivo:", ex)
        );
    }

    private void continuarDescifrado(File archivo, ArchivoLeido leido) {

        CryptoFileManager.DatosCifrados datos = leido.datos();
        String algoritmo = datos.algoritmo;
        boolean esRSA = algoritmo.equals("RSA");

        // Sincronizar los controles con lo que dice el archivo.
        if (!esRSA) {
            modoElegido = datos.modo;
        }
        algoritmoBox.setSelectedItem(algoritmo);

        String detalle = archivo.getName() + ", "
                + (esRSA ? "RSA con OAEP" : algoritmo + " en modo " + datos.modo);

        visorCifrada.mostrar(leido.vista(), detalle, datos.datos);
        estadoLabel.setText("Archivo leído.");

        if (esRSA) {
            descifrarImagenRSA(datos);
            return;
        }

        // AES, DES o HILL, solicita contraseña
        char[] password = pedirPassword();

        if (password == null) {
            estadoLabel.setText("Descifrado cancelado.");
            return;
        }

        ejecutar(
                "Descifrando con " + algoritmo + "-" + datos.modo + "…",
                () -> {
                    try {
                        return descifrarSimetrico(datos, password);
                    } finally {
                        Arrays.fill(password, '\0');
                    }
                },
                r -> {
                    keyPanel.mostrarParametrosOperacion(
                            algoritmo, datos.modo, datos.salt, datos.iv, r.matrizHill(),
                            "HMAC verificado. Parámetros leídos de " + archivo.getName(), true
                    );
                    guardarImagenRecuperada(r.imagen());
                },
                ex -> mostrarError("Error al descifrar.", "Error", "Error al descifrar:", ex)
        );
    }

    // ==========================================
    // DESCIFRAR IMAGEN CON RSA
    // ==========================================

    private void descifrarImagenRSA(CryptoFileManager.DatosCifrados datos) {

        JFileChooser selector = new JFileChooser();
        selector.setDialogTitle("Selecciona la clave privada RSA");
        selector.setFileFilter(
                new FileNameExtensionFilter("Clave privada RSA", "key")
        );

        if (selector.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            estadoLabel.setText("Descifrado cancelado.");
            return;
        }

        File archivoClavePrivada = selector.getSelectedFile();

        ejecutar(
                "Descifrando con RSA…",
                () -> descifrarRSA(datos, archivoClavePrivada),
                this::guardarImagenRecuperada,
                ex -> mostrarError(
                        "Error al descifrar con RSA.",
                        "Error RSA",
                        "Error al descifrar con RSA:",
                        ex
                )
        );
    }

    // ==========================================
    // 6. GUARDAR IMAGEN RECUPERADA
    // ==========================================

    private void guardarImagenRecuperada(BufferedImage recuperada) {

        JFileChooser selector = new JFileChooser();
        selector.setSelectedFile(new File("imagen_descifrada.png"));
        selector.setFileFilter(new FileNameExtensionFilter("Imagen PNG", "png"));

        if (selector.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            mostrarDescifrada(recuperada, "Sin guardar");
            estadoLabel.setText("Descifrado completado, pero no se guardó la imagen.");
            return;
        }

        File elegido = selector.getSelectedFile();
        File destino = elegido.getName().toLowerCase().endsWith(".png")
                ? elegido
                : new File(elegido.getAbsolutePath() + ".png");

        ejecutar(
                "Guardando " + destino.getName() + "…",
                () -> {
                    ImageManager.saveImage(recuperada, destino);
                    // Se vuelve a leer del disco para validar el archivo guardado.
                    try {
                        return ImageManager.loadImage(destino);
                    } catch (Exception ex) {
                        // Un PNG muy grande puede superar el limite de lectura.
                        return recuperada;
                    }
                },
                desdeDisco -> {
                    mostrarDescifrada(desdeDisco, "Guardada en " + destino.getName());
                    estadoLabel.setText("Imagen descifrada correctamente.");

                    JOptionPane.showMessageDialog(
                            this,
                            "Imagen recuperada correctamente:\n" + destino.getAbsolutePath(),
                            "Descifrado completado",
                            JOptionPane.INFORMATION_MESSAGE
                    );
                },
                ex -> mostrarError(
                        "Error al guardar la imagen.",
                        "Error",
                        "Error al guardar la imagen:",
                        ex
                )
        );
    }

    private void mostrarDescifrada(BufferedImage imagen, String detalle) {

        infoHashPanel.mostrarResultadoDescifrado(imagen);

        String original = infoHashPanel.getHashOriginalActual();
        if (!original.isEmpty()) {
            boolean igual = original.equals(infoHashPanel.getHashRecuperadaActual());
            detalle += igual ? ", idéntica a la original" : ", distinta a la original";
        }

        visorDescifrada.mostrar(imagen, detalle, muestraPixeles(imagen));
    }

    // ==========================================
    // 7. OPERACIONES CRIPTOGRAFICAS (sin interfaz)
    // ==========================================

    record ResultadoCifrado(
            BufferedImage vista,
            byte[] muestraCifrada,
            int bytesOriginales,
            int bytesCifrados,
            byte[] salt,
            byte[] iv,
            int[][] matrizHill,
            File archivoVisual,
            File archivoPublica,
            File archivoPrivada,
            int bitsRSA
    ) {}

    record ArchivoLeido(CryptoFileManager.DatosCifrados datos, BufferedImage vista) {}

    record ResultadoDescifrado(BufferedImage imagen, int[][] matrizHill) {}

    static ResultadoCifrado cifrarSimetrico(
            BufferedImage imagen,
            String algoritmo,
            String modo,
            char[] password,
            File destino
    ) throws Exception {

        // PASO 1: CONVERTIR IMAGEN A BYTES RGBA
        byte[] datosOriginales = ImageManager.imageToBytes(imagen);

        // PASO 2: GENERAR SALT, CLAVES E IV
        byte[] salt = AESManager.generarSalt();
        byte[] iv = null;
        byte[] datosCifrados = null;
        SecretKey claveHMAC = null;
        int[][] matrizHill = null;

        // ======================================
        // AES
        // ======================================
        if (algoritmo.equals("AES")) {

            AESManager.Claves claves = AESManager.generarClaves(password, salt);
            claveHMAC = claves.claveHMAC;

            if (!modo.equals("ECB")) {
                iv = AESManager.generarIV();
            }

            datosCifrados = AESManager.cifrar(datosOriginales, claves.claveAES, modo, iv);

        }
        // ======================================
        // DES
        // ======================================
        else if (algoritmo.equals("DES")) {

            DESManager.Claves claves = DESManager.generarClaves(password, salt);
            claveHMAC = claves.claveHMAC;

            if (!modo.equals("ECB")) {
                iv = DESManager.generarIV();
            }

            datosCifrados = DESManager.cifrar(datosOriginales, claves.claveDES, modo, iv);

        }
        // ======================================
        // HILL
        // ======================================
        else if (algoritmo.equals("HILL")) {

            HillManager.Claves claves = HillManager.generarClaves(password, salt);
            claveHMAC = claves.claveHMAC;
            matrizHill = claves.claveHill;

            if (!modo.equals("ECB")) {
                iv = HillManager.generarIV();
            }

            // Se utiliza la matriz original para cifrar.
            datosCifrados = HillManager.cifrar(datosOriginales, claves.claveHill, modo, iv);
        }

        // PASO 3: GUARDAR ARCHIVO .ICRYPT CON HMAC
        CryptoFileManager.guardarArchivo(
                destino,
                algoritmo,
                modo,
                imagen.getWidth(),
                imagen.getHeight(),
                salt,
                iv,
                datosCifrados,
                claveHMAC
        );

        // PASO 4: GENERAR IMAGEN PNG CIFRADA
        BufferedImage visual = construirImagenCifrada(
                datosCifrados,
                imagen.getWidth(),
                imagen.getHeight()
        );
        File archivoVisual = guardarImagenVisual(visual, destino);

        return new ResultadoCifrado(
                sinAlfa(visual),
                primeros(datosCifrados),
                datosOriginales.length,
                datosCifrados.length,
                salt,
                iv,
                matrizHill,
                archivoVisual,
                null,
                null,
                0
        );
    }

    /** Si llavePublica es null se genera y se guarda un par nuevo. */
    static ResultadoCifrado cifrarRSA(
            BufferedImage imagen,
            PublicKey llavePublica,
            File destino
    ) throws Exception {

        // PASO 1: Convertir imagen a bytes.
        byte[] datosOriginales = ImageManager.imageToBytes(imagen);

        // PASO 2: Generar par de claves RSA (si no se cargo una publica).
        KeyPair claves = llavePublica == null ? RSAManager.generarLlaves() : null;
        PublicKey publica = claves != null ? claves.getPublic() : llavePublica;

        // PASO 3: Cifrar directamente con RSA.
        byte[] datosCifrados = RSAManager.cifrar(datosOriginales, publica);

        // PASO 4: Guardar archivo .icrypt.
        CryptoFileManager.guardarArchivoRSA(
                destino,
                imagen.getWidth(),
                imagen.getHeight(),
                datosCifrados
        );

        // PASO 5: Guardar las claves.
        File archivoPublica = null;
        File archivoPrivada = null;

        if (claves != null) {
            String nombre = sinExtension(destino.getName());
            File directorio = destino.getAbsoluteFile().getParentFile();

            archivoPublica = new File(directorio, nombre + "_publica.key");
            archivoPrivada = new File(directorio, nombre + "_privada.key");

            RSAManager.guardarLlavePublica(claves.getPublic(), archivoPublica);
            RSAManager.guardarClavePrivada(claves.getPrivate(), archivoPrivada);
        }

        // PASO 6: Generar representacion visual RSA.
        BufferedImage visual = construirImagenCifradaRSA(datosCifrados, imagen.getWidth());
        File archivoVisual = guardarImagenVisual(visual, destino);

        return new ResultadoCifrado(
                sinAlfa(visual),
                primeros(datosCifrados),
                datosOriginales.length,
                datosCifrados.length,
                null,
                null,
                null,
                archivoVisual,
                archivoPublica,
                archivoPrivada,
                ((RSAKey) publica).getModulus().bitLength()
        );
    }

    static ArchivoLeido leerParaDescifrar(File archivo) throws Exception {

        CryptoFileManager.DatosCifrados datos = CryptoFileManager.leerArchivo(archivo);

        BufferedImage vista = null;
        try {
            vista = sinAlfa(datos.algoritmo.equals("RSA")
                    ? construirImagenCifradaRSA(datos.datos, datos.ancho)
                    : construirImagenCifrada(datos.datos, datos.ancho, datos.alto));
        } catch (IllegalArgumentException ex) {
            // Sin vista previa: el descifrado mostrara el problema del archivo.
        }

        return new ArchivoLeido(datos, vista);
    }

    static ResultadoDescifrado descifrarSimetrico(
            CryptoFileManager.DatosCifrados datos,
            char[] password
    ) throws Exception {

        String algoritmo = datos.algoritmo;
        String modo = datos.modo;
        byte[] datosDescifrados = null;
        int[][] matrizHill = null;

        // ======================================
        // AES
        // ======================================
        if (algoritmo.equals("AES")) {

            AESManager.Claves claves = AESManager.generarClaves(password, datos.salt);

            // VERIFICAR HMAC
            if (!AESManager.verificarHMAC(
                    datos.contenidoAutenticado,
                    claves.claveHMAC,
                    datos.hmac
            )) {
                throw errorHMAC();
            }

            datosDescifrados = AESManager.descifrar(datos.datos, claves.claveAES, modo, datos.iv);

        }
        // ======================================
        // DES
        // ======================================
        else if (algoritmo.equals("DES")) {

            DESManager.Claves claves = DESManager.generarClaves(password, datos.salt);

            if (!DESManager.verificarHMAC(
                    datos.contenidoAutenticado,
                    claves.claveHMAC,
                    datos.hmac
            )) {
                throw errorHMAC();
            }

            datosDescifrados = DESManager.descifrar(datos.datos, claves.claveDES, modo, datos.iv);

        }
        // ======================================
        // HILL
        // ======================================
        else if (algoritmo.equals("HILL")) {

            HillManager.Claves claves = HillManager.generarClaves(password, datos.salt);

            // VERIFICAR HMAC
            if (!HillManager.verificarHMAC(
                    datos.contenidoAutenticado,
                    claves.claveHMAC,
                    datos.hmac
            )) {
                throw errorHMAC();
            }

            matrizHill = claves.claveHill;

            // CFB utiliza la matriz original; ECB y CBC la inversa.
            int[][] matrizDescifrado = modo.equals("CFB")
                    ? claves.claveHill
                    : claves.inversaHill;

            datosDescifrados = HillManager.descifrar(datos.datos, matrizDescifrado, modo, datos.iv);

        } else {
            throw new IllegalArgumentException("Algoritmo no reconocido: " + algoritmo);
        }

        // PASO FINAL: RECONSTRUIR IMAGEN
        return new ResultadoDescifrado(
                reconstruirImagen(datosDescifrados, datos.ancho, datos.alto),
                matrizHill
        );
    }

    static BufferedImage descifrarRSA(
            CryptoFileManager.DatosCifrados datos,
            File archivoClavePrivada
    ) throws Exception {

        // Cargar la clave privada.
        PrivateKey llavePrivada = RSAManager.cargarLlavePrivada(archivoClavePrivada);

        // Verificar la integridad del archivo mediante SHA-256.
        if (!CryptoFileManager.verificarIntegridadRSA(datos)) {
            throw new SecurityException(
                    "La integridad del archivo RSA no pudo verificarse."
            );
        }

        // Descifrar los datos y reconstruir la imagen.
        byte[] datosDescifrados = RSAManager.descifrar(datos.datos, llavePrivada);

        return reconstruirImagen(datosDescifrados, datos.ancho, datos.alto);
    }

    private static SecurityException errorHMAC() {
        return new SecurityException(
                "La autenticación HMAC falló. "
                + "La contraseña puede ser incorrecta "
                + "o el archivo fue modificado."
        );
    }

    private static BufferedImage reconstruirImagen(byte[] datos, int ancho, int alto) {

        long longitudEsperada = (long) ancho * alto * 4;

        if (longitudEsperada != datos.length) {
            throw new IllegalArgumentException(
                    "La cantidad de bytes recuperados "
                    + "no coincide con las dimensiones "
                    + "de la imagen.\n"
                    + "Bytes esperados: " + longitudEsperada + "\n"
                    + "Bytes recuperados: " + datos.length
            );
        }

        return ImageManager.bytesToImage(datos, ancho, alto);
    }

    // ==========================================
    // 8. REPRESENTACION VISUAL DEL CIFRADO
    // ==========================================

    private static BufferedImage construirImagenCifrada(
            byte[] datosCifrados,
            int ancho,
            int alto
    ) {

        long longitudEsperada = (long) ancho * alto * 4;

        if (longitudEsperada > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("La imagen es demasiado grande.");
        }

        int longitudVisual = (int) longitudEsperada;

        if (datosCifrados.length < longitudVisual) {
            throw new IllegalArgumentException(
                    "No hay suficientes bytes cifrados "
                    + "para generar la imagen visual."
            );
        }

        return ImageManager.bytesToImage(
                Arrays.copyOf(datosCifrados, longitudVisual),
                ancho,
                alto
        );
    }

    // GENERAR REPRESENTACION VISUAL RSA
    private static BufferedImage construirImagenCifradaRSA(
            byte[] datosCifrados,
            int anchoOriginal
    ) {

        if (datosCifrados == null || datosCifrados.length == 0) {
            throw new IllegalArgumentException("No existen datos cifrados para representar.");
        }

        if (anchoOriginal <= 0) {
            throw new IllegalArgumentException("El ancho de la imagen no es válido.");
        }

        // Cada pixel utilizara 3 bytes: rojo, verde y azul.
        long cantidadPixeles = (datosCifrados.length + 2L) / 3L;

        // Mantener el ancho de la imagen original.
        int ancho = anchoOriginal;

        // Calcular la altura necesaria.
        long altoCalculado = (cantidadPixeles + ancho - 1) / ancho;

        if (altoCalculado > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("La imagen visual RSA es demasiado grande.");
        }

        int alto = (int) altoCalculado;

        // Comprobar el tamano del arreglo RGBA.
        long longitudRGBA = (long) ancho * alto * 4;

        if (longitudRGBA > Integer.MAX_VALUE) {
            throw new IllegalArgumentException(
                    "La imagen visual RSA supera el tamaño permitido."
            );
        }

        // Crear arreglo RGBA.
        byte[] datosVisuales = new byte[(int) longitudRGBA];
        int posicion = 0;

        // Convertir los bytes cifrados en pixeles.
        for (int i = 0; i < ancho * alto; i++) {

            int indice = i * 4;

            // Canales rojo, verde y azul.
            for (int canal = 0; canal < 3; canal++) {
                if (posicion < datosCifrados.length) {
                    datosVisuales[indice + canal] = datosCifrados[posicion++];
                }
            }

            // Canal alfa: completamente opaco.
            datosVisuales[indice + 3] = (byte) 255;
        }

        return ImageManager.bytesToImage(datosVisuales, ancho, alto);
    }

    private static File guardarImagenVisual(BufferedImage imagen, File archivoCrypt)
            throws Exception {

        File directorio = archivoCrypt.getAbsoluteFile().getParentFile();
        File destinoPNG = new File(
                directorio,
                sinExtension(archivoCrypt.getName()) + "_visual.png"
        );

        ImageManager.saveImage(imagen, destinoPNG);

        return destinoPNG;
    }

    private static String sinExtension(String nombre) {
        int punto = nombre.lastIndexOf('.');
        return punto > 0 ? nombre.substring(0, punto) : nombre;
    }

    /**
     * Copia opaca solo para mostrar en pantalla: el canal alfa cifrado es ruido
     * y ocultaria los patrones. El PNG guardado conserva los 4 canales.
     */
    private static BufferedImage sinAlfa(BufferedImage origen) {
        int ancho = origen.getWidth();
        int alto = origen.getHeight();
        BufferedImage copia = new BufferedImage(ancho, alto, BufferedImage.TYPE_INT_RGB);
        int[] fila = new int[ancho];
        for (int y = 0; y < alto; y++) {
            origen.getRGB(0, y, ancho, 1, fila, 0, ancho);
            copia.setRGB(0, y, ancho, 1, fila, 0, ancho);
        }
        return copia;
    }

    private static byte[] primeros(byte[] datos) {
        return Arrays.copyOf(datos, Math.min(8, datos.length));
    }

    /** Bytes RGBA de los dos primeros pixeles. */
    private static byte[] muestraPixeles(BufferedImage imagen) {
        int pixeles = (int) Math.min(2, (long) imagen.getWidth() * imagen.getHeight());
        byte[] muestra = new byte[pixeles * 4];
        for (int i = 0; i < pixeles; i++) {
            int p = imagen.getRGB(i % imagen.getWidth(), i / imagen.getWidth());
            muestra[i * 4] = (byte) (p >> 16);
            muestra[i * 4 + 1] = (byte) (p >> 8);
            muestra[i * 4 + 2] = (byte) p;
            muestra[i * 4 + 3] = (byte) (p >>> 24);
        }
        return muestra;
    }

    // ==========================================
    // 9. MESA DE COMPARACION
    // ==========================================

    /** Fondo oscuro con las tres vistas y flechas que marcan el recorrido. */
    private static final class Mesa extends JPanel {

        Mesa() {
            super(new GridLayout(1, 3, 26, 0));
            setOpaque(false);
            setBorder(Tema.margen(12, 12, 12, 12));
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            Tema.suavizar(g2);
            g2.setColor(Tema.MESA);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), 18, 18);

            g2.setColor(Tema.MESA_SUAVE);
            g2.setStroke(new BasicStroke(2f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            for (int i = 0; i + 1 < getComponentCount(); i++) {
                Component izquierda = getComponent(i);
                Component derecha = getComponent(i + 1);
                int x = (izquierda.getX() + izquierda.getWidth() + derecha.getX()) / 2;
                int y = getHeight() / 2;
                g2.drawLine(x - 3, y - 7, x + 4, y);
                g2.drawLine(x + 4, y, x - 3, y + 7);
            }
            g2.dispose();
        }
    }

    // ==========================================
    // 10. METODO PRINCIPAL
    // ==========================================

    public static void main(String[] args) {

        SwingUtilities.invokeLater(() -> {

            Tema.instalar();

            Main ventana = new Main();
            ventana.setVisible(true);
        });
    }
}
