import com.sun.net.httpserver.*;
import java.net.*; import java.net.http.*; import java.nio.charset.StandardCharsets; import java.security.*; import java.security.spec.*; import java.time.*; import java.util.*; import java.util.concurrent.*; import java.util.regex.*;

// Fixed-profile educational implementation; not a general Structured Fields parser.
public class Demo {
 static final String AUTH="127.0.0.1:18780", DIR="http://127.0.0.1:18781/.well-known/http-message-signatures-directory", AGENT="https://agent.example/.well-known/http-message-signatures-directory";
 static final String COVER="(\"@method\" \"@authority\" \"@path\" \"signature-agent\";key=\"sig1\")";
 static final Base64.Encoder URL=Base64.getUrlEncoder().withoutPadding();
 static final HttpClient HTTP=HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
 static final Map<String,Long> NONCES=new ConcurrentHashMap<>();
 static final Pattern PARAM=Pattern.compile(Pattern.quote(COVER)+";created=(\\d+);expires=(\\d+);nonce=\"([A-Za-z0-9-]+)\";keyid=\"([A-Za-z0-9_-]+)\";tag=\"web-bot-auth\"");
 static volatile PublicKey cached; static volatile long cacheUntil; static String kid; static KeyPair good,bad;
 static byte[] bytes(String s){return s.getBytes(StandardCharsets.UTF_8);}
 static String thumb(String x)throws Exception{return URL.encodeToString(MessageDigest.getInstance("SHA-256").digest(bytes("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\""+x+"\"}")));}
 static String base(String method,String path,String agent,String params){return "\"@method\": "+method+"\n\"@authority\": "+AUTH+"\n\"@path\": "+path+"\n\"signature-agent\";key=\"sig1\": \""+agent+"\"\n\"@signature-params\": "+params;}
 static void reply(HttpExchange e,int status,String message)throws java.io.IOException{byte[] b=bytes(message);e.getResponseHeaders().set("Content-Type","text/plain; charset=utf-8");e.sendResponseHeaders(status,b.length);try(var out=e.getResponseBody()){out.write(b);}}
 static synchronized PublicKey resolve(String requested)throws Exception{
  if(cached!=null && System.currentTimeMillis()<cacheUntil && requested.equals(kid))return cached;
  // Fixed allowlisted local mapping: never fetch an arbitrary client-supplied URL.
  var r=HTTP.send(HttpRequest.newBuilder(URI.create(DIR)).timeout(Duration.ofSeconds(3)).build(),HttpResponse.BodyHandlers.ofString());
  if(r.statusCode()!=200)throw new IllegalArgumentException("directory unavailable");
  var m=Pattern.compile("\"x\":\"([A-Za-z0-9_-]+)\"").matcher(r.body());if(!m.find())throw new IllegalArgumentException("no key");
  String x=m.group(1);if(!thumb(x).equals(requested))throw new IllegalArgumentException("unknown key");
  byte[] raw=Base64.getUrlDecoder().decode(x);if(raw.length!=32)throw new IllegalArgumentException("bad key");
  byte[] prefix=HexFormat.of().parseHex("302a300506032b6570032100");byte[] der=new byte[44];System.arraycopy(prefix,0,der,0,12);System.arraycopy(raw,0,der,12,32);
  cached=KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(der));cacheUntil=System.currentTimeMillis()+30000;return cached;
 }
 static void merchant(HttpExchange e)throws java.io.IOException{
  try{
   var h=e.getRequestHeaders();String agent=h.getFirst("Signature-Agent"), input=h.getFirst("Signature-Input"), sig=h.getFirst("Signature");String path=e.getRequestURI().getRawPath();
   if(!AUTH.equals(h.getFirst("Host"))||e.getRequestURI().getRawQuery()!=null||!e.getRequestMethod().equals("GET")){reply(e,400,"unsupported request profile");return;}
   if(!("sig1=\""+AGENT+"\"").equals(agent)){reply(e,403,"unknown agent");return;}
   if(input==null||!input.startsWith("sig1=")||sig==null||!sig.startsWith("sig1=:")||!sig.endsWith(":")){reply(e,401,"missing signature");return;}
   String p=input.substring(5);var m=PARAM.matcher(p);if(!m.matches()){reply(e,401,"unsupported signature profile");return;}
   long created=Long.parseLong(m.group(1)),expires=Long.parseLong(m.group(2)),now=Instant.now().getEpochSecond();
   if(created>now+5||expires<=now||expires<=created||expires-created>60){reply(e,401,"expired or invalid lifetime");return;}
   var verifier=Signature.getInstance("Ed25519");verifier.initVerify(resolve(m.group(4)));verifier.update(bytes(base(e.getRequestMethod(),path,AGENT,p)));
   if(!verifier.verify(Base64.getDecoder().decode(sig.substring(6,sig.length()-1)))){reply(e,401,"invalid signature");return;}
   NONCES.entrySet().removeIf(n->n.getValue()<=now);if(NONCES.putIfAbsent(AGENT+":"+m.group(3),expires)!=null){reply(e,409,"replay detected");return;}
   if(path.equals("/checkout")){reply(e,403,"agent authenticated; separate user authorization required");return;}
   if(!path.equals("/products")){reply(e,404,"not found");return;}
   reply(e,200,"verified agent; Dell demo laptop $899");
  }catch(Exception ex){reply(e,401,"verification failed");}
 }
 static HttpRequest request(String scenario)throws Exception{
  long now=Instant.now().getEpochSecond()-(scenario.equals("expired")?120:0);String path=scenario.equals("checkout")?"/checkout":"/products";
  String p=COVER+";created="+now+";expires="+(now+60)+";nonce=\""+UUID.randomUUID()+"\";keyid=\""+kid+"\";tag=\"web-bot-auth\"";
  var signer=Signature.getInstance("Ed25519");signer.initSign(scenario.equals("forged")?bad.getPrivate():good.getPrivate());signer.update(bytes(base("GET",path,AGENT,p)));String sig=Base64.getEncoder().encodeToString(signer.sign());
  return HttpRequest.newBuilder(URI.create("http://"+AUTH+(scenario.equals("tampered")?"/checkout":path))).header("Signature-Agent","sig1=\""+(scenario.equals("unknown")?"https://unknown.example/keys":AGENT)+"\"").header("Signature-Input","sig1="+p).header("Signature","sig1=:"+sig+":").timeout(Duration.ofSeconds(5)).build();
 }
 static void check(String name,HttpRequest q,int expected)throws Exception{var r=HTTP.send(q,HttpResponse.BodyHandlers.ofString());System.out.println(name+" -> "+r.statusCode()+" "+r.body());if(r.statusCode()!=expected)throw new AssertionError(name);}
 public static void main(String[] args)throws Exception{
  var gen=KeyPairGenerator.getInstance("Ed25519");good=gen.generateKeyPair();bad=gen.generateKeyPair();byte[] der=good.getPublic().getEncoded();String x=URL.encodeToString(Arrays.copyOfRange(der,der.length-32,der.length));kid=thumb(x);
  var directory=HttpServer.create(new InetSocketAddress("127.0.0.1",18781),0);directory.createContext("/.well-known/http-message-signatures-directory",e->reply(e,200,"{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\""+x+"\",\"kid\":\""+kid+"\"}]}"));directory.start();
  var merchant=HttpServer.create(new InetSocketAddress("127.0.0.1",18780),0);merchant.createContext("/",Demo::merchant);merchant.start();
  try{var q=request("valid");System.out.println(q.headers().map());check("valid",q,200);check("replay",q,409);check("forged",request("forged"),401);check("tampered",request("tampered"),401);check("expired",request("expired"),401);check("unknown",request("unknown"),403);check("checkout",request("checkout"),403);System.out.println("All 7 checks passed.");}finally{merchant.stop(0);directory.stop(0);}
 }
}
