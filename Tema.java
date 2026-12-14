import java.awt.*;
import java.awt.geom.Path2D;
import java.awt.image.BufferedImage;
import javax.swing.*;
import javax.swing.border.AbstractBorder;
import javax.swing.border.Border;
import javax.swing.border.EmptyBorder;
import javax.swing.plaf.basic.BasicButtonUI;
import javax.swing.plaf.basic.BasicComboBoxUI;
import javax.swing.plaf.basic.BasicScrollBarUI;
import javax.swing.plaf.basic.BasicTabbedPaneUI;
import javax.swing.plaf.basic.BasicTextFieldUI;

/**
 * Apariencia de ImageCrypt: colores, tipografias y estilo de los controles.
 * Se apoya en Nimbus (incluido en el JDK), sin librerias externas.
 */
final class Tema {

    static final Color FONDO = new Color(0xEEF1F5);
    static final Color SUPERFICIE = Color.WHITE;
    static final Color TINTA = new Color(0x17202E);
    static final Color TINTA_SUAVE = new Color(0x556175);
    static final Color BORDE = new Color(0xD3DAE5);
    static final Color CAMPO_FIJO = new Color(0xF2F4F8);
    static final Color ACENTO = new Color(0x2B50C8);
    static final Color ACENTO_OSCURO = new Color(0x203D9C);
    static final Color ACENTO_SUAVE = new Color(0xE7ECFB);

    // Mesa de comparacion (fondo oscuro para que las imagenes destaquen)
    static final Color MESA = new Color(0x141B29);
    static final Color MESA_MARCO = new Color(0x1F293C);
    static final Color MESA_TEXTO = new Color(0xE9EDF6);
    static final Color MESA_SUAVE = new Color(0x97A4BC);
    static final Color MESA_BYTES = new Color(0x8FB0FF);

    private static final String FAMILIA_UI = elegirFamilia("Segoe UI", Font.SANS_SERIF);
    private static final String FAMILIA_SEMI = elegirFamilia("Segoe UI Semibold", FAMILIA_UI);
    private static final String FAMILIA_TITULO = elegirFamilia("Bahnschrift", FAMILIA_SEMI);
    private static final String FAMILIA_MONO = elegirFamilia("Cascadia Mono",
            elegirFamilia("Consolas", Font.MONOSPACED));

    private Tema() {
    }

    // ==========================================
    // TIPOGRAFIA
    // ==========================================

    private static String elegirFamilia(String preferida, String alternativa) {
        for (String familia : GraphicsEnvironment.getLocalGraphicsEnvironment()
                .getAvailableFontFamilyNames()) {
            if (familia.equalsIgnoreCase(preferida)) {
                return familia;
            }
        }
        return alternativa;
    }

    static Font texto(float tamano) {
        return new Font(FAMILIA_UI, Font.PLAIN, 13).deriveFont(tamano);
    }

    static Font seminegrita(float tamano) {
        int estilo = FAMILIA_SEMI.equals(FAMILIA_UI) ? Font.BOLD : Font.PLAIN;
        return new Font(FAMILIA_SEMI, estilo, 13).deriveFont(tamano);
    }

    static Font titulo(float tamano) {
        return new Font(FAMILIA_TITULO, Font.BOLD, 13).deriveFont(tamano);
    }

    static Font mono(float tamano) {
        return new Font(FAMILIA_MONO, Font.PLAIN, 12).deriveFont(tamano);
    }

    // ==========================================
    // LOOK AND FEEL
    // ==========================================

    static void instalar() {
        System.setProperty("awt.useSystemAAFontSettings", "on");

        UIManager.put("control", new Color(0xF4F6F9));
        UIManager.put("nimbusBase", new Color(0x2F4573));
        UIManager.put("nimbusBlueGrey", new Color(0xC3CBD9));
        UIManager.put("nimbusFocus", ACENTO);
        UIManager.put("nimbusOrange", ACENTO);
        UIManager.put("nimbusSelectionBackground", ACENTO);
        UIManager.put("nimbusSelectedText", Color.WHITE);
        UIManager.put("text", TINTA);

        try {
            for (UIManager.LookAndFeelInfo info : UIManager.getInstalledLookAndFeels()) {
                if ("Nimbus".equals(info.getName())) {
                    UIManager.setLookAndFeel(info.getClassName());
                    UIManager.getLookAndFeelDefaults().put("defaultFont", texto(13f));
                    break;
                }
            }
        } catch (Exception ex) {
            // Si Nimbus no esta disponible se conserva el Look and Feel por defecto.
            System.err.println("No se pudo aplicar Nimbus: " + ex.getMessage());
        }
    }

    static void suavizar(Graphics2D g) {
        g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);

        // El texto usa el mismo suavizado que el resto del escritorio.
        Object ajustes = Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints");
        if (ajustes instanceof java.util.Map<?, ?> mapa) {
            g.addRenderingHints(mapa);
        } else {
            g.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING,
                    RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        }
    }

    // ==========================================
    // BOTONES
    // ==========================================

    static void primario(JButton boton) {
        estilizarBoton(boton, true);
    }

    static void secundario(JButton boton) {
        estilizarBoton(boton, false);
    }

    private static void estilizarBoton(JButton boton, boolean primario) {
        boton.setUI(new BasicButtonUI() {
            @Override
            public void paint(Graphics g, JComponent c) {
                AbstractButton b = (AbstractButton) c;
                ButtonModel m = b.getModel();
                Graphics2D g2 = (Graphics2D) g.create();
                suavizar(g2);

                Color fondo;
                Color borde;
                if (!m.isEnabled()) {
                    fondo = CAMPO_FIJO;
                    borde = BORDE;
                } else if (primario) {
                    fondo = m.isPressed() || m.isRollover() ? ACENTO_OSCURO : ACENTO;
                    borde = fondo;
                } else {
                    fondo = m.isPressed() ? ACENTO_SUAVE : m.isRollover() ? CAMPO_FIJO : SUPERFICIE;
                    borde = m.isRollover() ? ACENTO : BORDE;
                }

                g2.setColor(fondo);
                g2.fillRoundRect(1, 1, c.getWidth() - 2, c.getHeight() - 2, 10, 10);
                g2.setColor(borde);
                g2.drawRoundRect(1, 1, c.getWidth() - 3, c.getHeight() - 3, 10, 10);

                if (b.isFocusOwner()) {
                    g2.setColor(primario ? Color.WHITE : ACENTO);
                    g2.drawRoundRect(3, 3, c.getWidth() - 7, c.getHeight() - 7, 7, 7);
                }
                g2.dispose();
                super.paint(g, c);
            }

            @Override
            protected void paintText(Graphics g, AbstractButton b, Rectangle r, String texto) {
                Graphics2D g2 = (Graphics2D) g.create();
                suavizar(g2);
                g2.setFont(b.getFont());
                g2.setColor(b.isEnabled() ? b.getForeground() : new Color(0x9AA4B4));
                g2.drawString(texto, r.x, r.y + g2.getFontMetrics().getAscent());
                g2.dispose();
            }
        });
        boton.setOpaque(false);
        boton.setContentAreaFilled(false);
        boton.setRolloverEnabled(true);
        boton.setFocusPainted(false);
        boton.setFont(seminegrita(13f));
        boton.setForeground(primario ? Color.WHITE : TINTA);
        boton.setBorder(new EmptyBorder(8, 16, 8, 16));
        boton.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
    }

    // ==========================================
    // CAMPOS DE TEXTO Y COMBOS
    // ==========================================

    static void campo(JTextField campo) {
        campo.setUI(new BasicTextFieldUI());
        campo.setOpaque(true);
        campo.setBackground(campo.isEditable() ? SUPERFICIE : CAMPO_FIJO);
        campo.setForeground(TINTA);
        campo.setCaretColor(TINTA);
        campo.setSelectionColor(ACENTO);
        campo.setSelectedTextColor(Color.WHITE);
        campo.setDisabledTextColor(new Color(0x9AA4B4));
        campo.setBorder(BorderFactory.createCompoundBorder(
                new Contorno(BORDE, ACENTO, 8),
                new EmptyBorder(4, 8, 4, 8)));
    }

    static <T> void combo(JComboBox<T> combo) {
        combo.setUI(new BasicComboBoxUI() {
            @Override
            protected JButton createArrowButton() {
                JButton flecha = new JButton() {
                    @Override
                    protected void paintComponent(Graphics g) {
                        Graphics2D g2 = (Graphics2D) g.create();
                        suavizar(g2);
                        g2.setColor(isEnabled() && comboBox.isEnabled() ? TINTA_SUAVE : BORDE);
                        g2.setStroke(new BasicStroke(1.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
                        int cx = getWidth() / 2;
                        int cy = getHeight() / 2;
                        Path2D p = new Path2D.Float();
                        p.moveTo(cx - 4, cy - 2);
                        p.lineTo(cx, cy + 2);
                        p.lineTo(cx + 4, cy - 2);
                        g2.draw(p);
                        g2.dispose();
                    }
                };
                flecha.setUI(new BasicButtonUI());
                flecha.setOpaque(false);
                flecha.setContentAreaFilled(false);
                flecha.setBorder(new EmptyBorder(0, 0, 0, 0));
                flecha.setFocusable(false);
                flecha.setPreferredSize(new Dimension(28, 28));
                return flecha;
            }

            @Override
            public void paintCurrentValueBackground(Graphics g, Rectangle r, boolean foco) {
                // El fondo lo dibuja el propio combo.
            }

            @Override
            public void paint(Graphics g, JComponent c) {
                Graphics2D g2 = (Graphics2D) g.create();
                suavizar(g2);
                g2.setColor(c.isEnabled() ? SUPERFICIE : CAMPO_FIJO);
                g2.fillRoundRect(0, 0, c.getWidth() - 1, c.getHeight() - 1, 10, 10);
                g2.setColor(c.isFocusOwner() ? ACENTO : BORDE);
                g2.drawRoundRect(0, 0, c.getWidth() - 1, c.getHeight() - 1, 10, 10);

                Object valor = comboBox.getSelectedItem();
                if (valor != null) {
                    g2.setFont(comboBox.getFont());
                    g2.setColor(c.isEnabled() ? TINTA : TINTA_SUAVE);
                    FontMetrics fm = g2.getFontMetrics();
                    g2.drawString(valor.toString(), 10,
                            (c.getHeight() - fm.getHeight()) / 2 + fm.getAscent());
                }
                g2.dispose();
            }
        });
        combo.setOpaque(false);
        combo.setFont(seminegrita(13f));
        combo.setBorder(new EmptyBorder(1, 1, 1, 1));
        combo.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> lista, Object valor,
                    int indice, boolean seleccionado, boolean foco) {
                super.getListCellRendererComponent(lista, valor, indice, seleccionado, foco);
                setOpaque(true);
                setBackground(seleccionado ? ACENTO : SUPERFICIE);
                setForeground(seleccionado ? Color.WHITE : TINTA);
                setBorder(new EmptyBorder(5, 10, 5, 10));
                return this;
            }
        });
    }

    // ==========================================
    // TARJETAS, ETIQUETAS E INSIGNIAS
    // ==========================================

    /** Seccion con fondo blanco redondeado y titulo. Sustituye a TitledBorder. */
    static void tarjeta(JPanel panel, String titulo) {
        panel.setOpaque(false);
        panel.setBorder(new BordeTarjeta(titulo));
    }

    /** Hace transparentes los subpaneles para que se vea el fondo de la tarjeta. */
    static void transparentar(Container raiz) {
        for (Component hijo : raiz.getComponents()) {
            if (hijo instanceof JPanel panel) {
                panel.setOpaque(false);
                transparentar(panel);
            }
        }
    }

    static JLabel rotulo(String texto) {
        JLabel etiqueta = new JLabel(texto);
        etiqueta.setForeground(TINTA_SUAVE);
        return etiqueta;
    }

    /** Etiqueta de estado con fondo redondeado. */
    static final class Insignia extends JLabel {
        Insignia(String texto) {
            super(texto, SwingConstants.CENTER);
            setFont(seminegrita(13f));
            setBorder(new EmptyBorder(7, 12, 7, 12));
        }

        @Override
        public Dimension getMinimumSize() {
            return new Dimension(80, getPreferredSize().height);
        }

        @Override
        public Dimension getPreferredSize() {
            Dimension d = super.getPreferredSize();
            return new Dimension(Math.min(d.width, 360), d.height);
        }

        @Override
        public void setText(String texto) {
            super.setText(texto);
            setToolTipText(texto);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            suavizar(g2);
            g2.setColor(getBackground());
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), 10, 10);
            g2.dispose();
            super.paintComponent(g);
        }
    }

    private static final class BordeTarjeta extends AbstractBorder {
        private final String titulo;

        BordeTarjeta(String titulo) {
            this.titulo = titulo;
        }

        @Override
        public Insets getBorderInsets(Component c, Insets i) {
            i.set(titulo == null ? 12 : 38, 14, 12, 14);
            return i;
        }

        @Override
        public Insets getBorderInsets(Component c) {
            return getBorderInsets(c, new Insets(0, 0, 0, 0));
        }

        @Override
        public void paintBorder(Component c, Graphics g, int x, int y, int ancho, int alto) {
            Graphics2D g2 = (Graphics2D) g.create();
            suavizar(g2);
            // El borde se pinta antes que los hijos, por eso puede rellenar el fondo.
            g2.setColor(SUPERFICIE);
            g2.fillRoundRect(x, y, ancho - 1, alto - 1, 14, 14);
            g2.setColor(BORDE);
            g2.drawRoundRect(x, y, ancho - 1, alto - 1, 14, 14);
            if (titulo != null) {
                g2.setFont(Tema.titulo(14f));
                g2.setColor(TINTA);
                g2.drawString(titulo, x + 15, y + 25);
            }
            g2.dispose();
        }
    }

    /** Contorno redondeado que cambia de color cuando el componente tiene el foco. */
    private static final class Contorno extends AbstractBorder {
        private final Color normal;
        private final Color foco;
        private final int radio;

        Contorno(Color normal, Color foco, int radio) {
            this.normal = normal;
            this.foco = foco;
            this.radio = radio;
        }

        @Override
        public Insets getBorderInsets(Component c, Insets i) {
            i.set(1, 1, 1, 1);
            return i;
        }

        @Override
        public Insets getBorderInsets(Component c) {
            return getBorderInsets(c, new Insets(0, 0, 0, 0));
        }

        @Override
        public void paintBorder(Component c, Graphics g, int x, int y, int ancho, int alto) {
            Graphics2D g2 = (Graphics2D) g.create();
            suavizar(g2);
            g2.setColor(c.isFocusOwner() ? foco : normal);
            g2.drawRoundRect(x, y, ancho - 1, alto - 1, radio, radio);
            g2.dispose();
        }
    }

    static Border margen(int arriba, int izquierda, int abajo, int derecha) {
        return new EmptyBorder(arriba, izquierda, abajo, derecha);
    }

    // ==========================================
    // PESTANAS Y DESPLAZAMIENTO
    // ==========================================

    static void pestanas(JTabbedPane pestanas) {
        pestanas.setUI(new BasicTabbedPaneUI() {
            @Override
            protected void installDefaults() {
                super.installDefaults();
                tabInsets = new Insets(9, 16, 9, 16);
                selectedTabPadInsets = new Insets(0, 0, 0, 0);
                tabAreaInsets = new Insets(0, 14, 0, 14);
                contentBorderInsets = new Insets(1, 0, 0, 0);
            }

            @Override
            protected void paintTabBackground(Graphics g, int lugar, int indice,
                    int x, int y, int ancho, int alto, boolean seleccionada) {
                g.setColor(SUPERFICIE);
                g.fillRect(x, y, ancho, alto);
                if (seleccionada) {
                    g.setColor(ACENTO);
                    g.fillRect(x, y + alto - 3, ancho, 3);
                }
            }

            @Override
            protected void paintText(Graphics g, int lugar, Font fuente, FontMetrics fm,
                    int indice, String texto, Rectangle r, boolean seleccionada) {
                Graphics2D g2 = (Graphics2D) g.create();
                suavizar(g2);
                g2.setFont(fuente);
                g2.setColor(seleccionada ? ACENTO : TINTA_SUAVE);
                g2.drawString(texto, r.x, r.y + fm.getAscent());
                g2.dispose();
            }

            @Override
            protected void paintTabBorder(Graphics g, int lugar, int indice,
                    int x, int y, int ancho, int alto, boolean seleccionada) {
                // Sin borde: la pestana activa se marca con la linea inferior.
            }

            @Override
            protected void paintFocusIndicator(Graphics g, int lugar, Rectangle[] rects,
                    int indice, Rectangle icono, Rectangle texto, boolean seleccionada) {
                if (seleccionada && tabPane.isFocusOwner()) {
                    g.setColor(ACENTO);
                    g.drawLine(texto.x, texto.y + texto.height, texto.x + texto.width,
                            texto.y + texto.height);
                }
            }

            @Override
            protected void paintContentBorder(Graphics g, int lugar, int seleccionada) {
                int y = calculateTabAreaHeight(lugar, runCount, maxTabHeight);
                g.setColor(BORDE);
                g.fillRect(0, y, tabPane.getWidth(), 1);
            }
        });
        pestanas.setFont(seminegrita(13.5f));
        pestanas.setOpaque(true);
        pestanas.setBackground(SUPERFICIE);
        pestanas.setBorder(new EmptyBorder(0, 0, 0, 0));
    }

    /** Scroll vertical con barra delgada. */
    static JScrollPane desplazable(Component contenido) {
        JScrollPane scroll = new JScrollPane(contenido,
                ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.setBorder(new EmptyBorder(0, 0, 0, 0));
        scroll.getViewport().setBackground(FONDO);
        JScrollBar barra = scroll.getVerticalScrollBar();
        barra.setUI(new BasicScrollBarUI() {
            private JButton vacio() {
                JButton b = new JButton();
                b.setPreferredSize(new Dimension(0, 0));
                return b;
            }

            @Override
            protected JButton createDecreaseButton(int orientacion) {
                return vacio();
            }

            @Override
            protected JButton createIncreaseButton(int orientacion) {
                return vacio();
            }

            @Override
            protected Dimension getMinimumThumbSize() {
                return new Dimension(10, 40);
            }

            @Override
            protected void paintTrack(Graphics g, JComponent c, Rectangle r) {
                g.setColor(FONDO);
                g.fillRect(r.x, r.y, r.width, r.height);
            }

            @Override
            protected void paintThumb(Graphics g, JComponent c, Rectangle r) {
                Graphics2D g2 = (Graphics2D) g.create();
                suavizar(g2);
                g2.setColor(new Color(0xB4BECF));
                g2.fillRoundRect(r.x + 2, r.y + 2, r.width - 4, r.height - 4, 8, 8);
                g2.dispose();
            }
        });
        barra.setPreferredSize(new Dimension(10, 0));
        barra.setUnitIncrement(16);
        return scroll;
    }

    /** Panel que siempre ocupa el ancho disponible dentro de un scroll. */
    static class PanelDesplazable extends JPanel implements Scrollable {
        PanelDesplazable(LayoutManager layout) {
            super(layout);
        }

        @Override
        public Dimension getPreferredScrollableViewportSize() {
            return getPreferredSize();
        }

        @Override
        public int getScrollableUnitIncrement(Rectangle r, int orientacion, int direccion) {
            return 16;
        }

        @Override
        public int getScrollableBlockIncrement(Rectangle r, int orientacion, int direccion) {
            return r.height;
        }

        @Override
        public boolean getScrollableTracksViewportWidth() {
            return true;
        }

        @Override
        public boolean getScrollableTracksViewportHeight() {
            return false;
        }
    }

    // ==========================================
    // ICONO DE LA VENTANA (mosaico de bloques)
    // ==========================================

    static BufferedImage icono(int tamano) {
        BufferedImage imagen = new BufferedImage(tamano, tamano, BufferedImage.TYPE_INT_ARGB);
        Graphics2D g = imagen.createGraphics();
        int[] tonos = {
            0x2B50C8, 0x8FB0FF, 0x203D9C, 0x5C7FE6,
            0x141B29, 0x2B50C8, 0x8FB0FF, 0x203D9C,
            0x5C7FE6, 0x203D9C, 0x2B50C8, 0x141B29,
            0x8FB0FF, 0x141B29, 0x5C7FE6, 0x2B50C8
        };
        for (int i = 0; i < 16; i++) {
            int x = (i % 4) * tamano / 4;
            int y = (i / 4) * tamano / 4;
            g.setColor(new Color(tonos[i]));
            g.fillRect(x, y, (i % 4 + 1) * tamano / 4 - x, (i / 4 + 1) * tamano / 4 - y);
        }
        g.dispose();
        return imagen;
    }
}
