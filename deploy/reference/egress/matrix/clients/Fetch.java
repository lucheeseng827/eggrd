import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * Java 21's java.net.http.HttpClient through the proxy.
 *
 * <p>{@code Fetch <url> builder <host> <port>}: the proxy given to {@code HttpClient.Builder.proxy}
 * as {@code ProxySelector.of(host:port)}. {@code Fetch <url> default}: {@code
 * ProxySelector.getDefault()}, which reads {@code -Dhttps.proxyHost}/{@code -Dhttps.proxyPort}
 * (and {@code http.*} for http://). The CA comes from {@code -Djavax.net.ssl.trustStore}.
 * Prints the status and body, then {@code ELAPSED <seconds>} for the request alone (the JVM's
 * start is not in it); exits 1 unless the status is 200.
 */
public class Fetch {
  public static void main(String[] args) throws Exception {
    ProxySelector proxy =
        args[1].equals("builder")
            ? ProxySelector.of(new InetSocketAddress(args[2], Integer.parseInt(args[3])))
            : ProxySelector.getDefault();
    HttpClient client =
        HttpClient.newBuilder().proxy(proxy).connectTimeout(Duration.ofSeconds(10)).build();
    HttpRequest req =
        HttpRequest.newBuilder(URI.create(args[0])).timeout(Duration.ofSeconds(20)).build();
    long start = System.nanoTime();
    int code = 0;
    try {
      HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
      code = resp.statusCode();
      System.out.println(code + " " + resp.body().trim());
    } catch (Exception e) {
      System.out.println(e.getClass().getName() + ": " + e.getMessage());
    }
    System.out.printf("ELAPSED %.2f%n", (System.nanoTime() - start) / 1e9);
    System.exit(code == 200 ? 0 : 1);
  }
}
