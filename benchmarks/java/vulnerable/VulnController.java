import java.io.*;
import java.net.*;
import java.security.MessageDigest;
import java.sql.*;
import javax.crypto.Cipher;
import javax.servlet.http.*;
import javax.xml.parsers.DocumentBuilderFactory;

public class VulnController {
    private static final String API_KEY = "AIzaSyD9876543210abcdefghijklmnopqrstuvwx";

    public ResultSet getUser(HttpServletRequest req, Connection conn) throws Exception {
        String id = req.getParameter("id");
        Statement st = conn.createStatement();
        return st.executeQuery("SELECT * FROM users WHERE id = '" + id + "'");
    }

    public Process ping(HttpServletRequest req) throws Exception {
        String host = req.getParameter("host");
        return Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    public Object load(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        return ois.readObject();
    }

    public void parseXml(InputStream in) throws Exception {
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder().parse(in);
    }

    public String hash(String pw) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        return new String(md.digest(pw.getBytes()));
    }

    public Cipher weakCipher() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }

    public File openDoc(HttpServletRequest req) {
        String name = req.getParameter("file");
        return new File("/var/docs/" + name);
    }

    public void fetch(HttpServletRequest req) throws Exception {
        String target = req.getParameter("url");
        URL u = new URL(target);
        u.openConnection();
    }

    public void render(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String msg = req.getParameter("msg");
        resp.getWriter().write("<div>" + msg + "</div>");
    }
}
