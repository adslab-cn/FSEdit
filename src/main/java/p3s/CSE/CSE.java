package p3s.CSE;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.Random;

public class CSE {
    HashMap<String,BigInteger> pp;
    HashMap<String,BigInteger> sk;
    HashMap<String,BigInteger> pk;

    public HashMap<String,BigInteger> setup() {
        String p1 = "260104996415896318315101707092392179522346323314320264655038871360513501391155098615479428318424044257494060855883344635628097240259884026800882530512443874982544516908120569201002339410776944968166097315592196674304476868830580954684577824275175883641238709719327340601703513780348274887712570466543552226579";
        String q1="130052498207948159157550853546196089761173161657160132327519435680256750695577549307739714159212022128747030427941672317814048620129942013400441265256221937491272258454060284600501169705388472484083048657796098337152238434415290477342288912137587941820619354859663670300851756890174137443856285233271776113289";
        String g1 ="12103350902908027601275805659283310209887473535124726012020578988951442165624080851148980572788256938531916407533554969435516510521991570304448206205116427";
        BigInteger p = new BigInteger(p1);//P=2*Q+1
        BigInteger q = new BigInteger(q1);
        BigInteger g_1 = new BigInteger(g1);
        BigInteger g_2 = null;
        BigInteger x;
        while (true) {
            Random rnd = new Random();
            x = BigInteger.probablePrime(512, rnd);
            if (x.equals(BigInteger.valueOf(1)) == false) {
                g_2 = g_1.modPow(x,p);
                break;
            }
        }
        HashMap<String,BigInteger> pp = new HashMap<>();
        pp.put("p",p);
        pp.put("q",q);
        pp.put("g_1",g_1);
        pp.put("g_2",g_2);

        return pp;
    }
    public void setPP(){
        Random rnd = new Random();
        BigInteger p, q, g, x, y;
        while (true) {
            q = BigInteger.probablePrime(1024, rnd);
            p = q.multiply(BigInteger.valueOf(2)).add(BigInteger.valueOf(1));
            if (p.isProbablePrime(20)) break;
        }
        while (true) {
            g = BigInteger.probablePrime(512, rnd);
            x = g.multiply(g).mod(p);
            y = g.modPow(q, p);
            if (x.equals(BigInteger.valueOf(1)) == false && y.equals(BigInteger.valueOf(1)) == false) {
                break;
            }
        }
    }

    public void keyGen(){
        BigInteger[] sk1 = new BigInteger[5]; //x1,x2,y1,y2,z;
        for(int i=0;i<5;i++){
            while (true) {
                Random rnd = new Random();
                BigInteger x = BigInteger.probablePrime(512, rnd);
                if (x.equals(BigInteger.valueOf(1)) == false) {
                    sk1[i] = x;
                    break;
                }
            }
            HashMap<String,BigInteger> sk = new HashMap<>();
            sk.put("x1",sk1[0]);
            sk.put("x2",sk1[1]);
            sk.put("y1",sk1[2]);
            sk.put("y2",sk1[3]);
            sk.put("z",sk1[4]);
        BigInteger g1 = pp.get("g_1");
        BigInteger g2 = pp.get("g_2");
        BigInteger c,d,h;
        c = g1.modPow(sk.get("x1"),pp.get("q")).multiply(g2.modPow(sk.get("x2"),pp.get("q"))).mod(pp.get("q"));
        d = g1.modPow(sk.get("y1"),pp.get("q")).multiply(g2.modPow(sk.get("y2"),pp.get("q"))).mod(pp.get("q"));
        h = g1.modPow(sk.get("z"),pp.get("q"));
        HashMap<String,BigInteger> pk = new HashMap<>();
        pk.put("g1",g1);
        pk.put("g2",g2);
        pk.put("c",c);
        pk.put("d",d);
        pk.put("h",h);
        this.sk =sk;
        this.pk =pk;
    }
    }

    public BigInteger[] Enc(BigInteger[] pk, BigInteger m){
        BigInteger r;
        while (true) {
            Random rnd = new Random();
            BigInteger x = BigInteger.probablePrime(512, rnd);
            if (x.equals(BigInteger.valueOf(1)) == false) {
                r = x;
                break;
            }
        }
        BigInteger g1 = pk[0];
        BigInteger g2 = pk[1];
        BigInteger u1 = g1.modPow(r,pp.get("q"));
        BigInteger u2 = g2.modPow(r,pp.get("q"));
        BigInteger e = pk[4].modPow(r,pp.get("q")).multiply(m).mod(pp.get("q"));
        byte[] Hm = new byte[u1.toByteArray().length+u2.toByteArray().length+e.toByteArray().length];
        System.arraycopy(u1.toByteArray(),0,Hm,0,u1.toByteArray().length);
        System.arraycopy(u2.toByteArray(),0,Hm,u1.toByteArray().length,u2.toByteArray().length);
        System.arraycopy(e.toByteArray(),0,Hm ,u1.toByteArray().length + u2.toByteArray().length, e.toByteArray().length);

        BigInteger a = hashByteToBigInteger(Hm,pp.get("q"));
        BigInteger v = pk[2].modPow(r,pp.get("q")).multiply(pk[3].modPow(r.multiply(a),pp.get("q"))).mod(pp.get("q"));
        BigInteger[] ciphertext = new BigInteger[]{u1, u2, e, v};
        return ciphertext;
    }

    public BigInteger Dec(BigInteger[] sk, BigInteger[] c){
        BigInteger u1 = c[0];
        BigInteger u2 = c[1];
        BigInteger e = c[2];
        byte[] Hm = new byte[u1.toByteArray().length+u2.toByteArray().length+e.toByteArray().length];
        System.arraycopy(u1.toByteArray(),0,Hm,0,u1.toByteArray().length);
        System.arraycopy(u2.toByteArray(),0,Hm,u1.toByteArray().length,u2.toByteArray().length);
        System.arraycopy(e.toByteArray(),0,Hm ,u1.toByteArray().length + u2.toByteArray().length, e.toByteArray().length);
        BigInteger a = hashByteToBigInteger(Hm,pp.get("q"));

        BigInteger tmp = u1.modPow(sk[0].add(sk[2].multiply(a)),pp.get("q")).multiply( u1.modPow(sk[1].add(sk[3].multiply(a)),pp.get("q")) ).mod(pp.get("q"));
        if (tmp.equals(c[3])==false) {
            return null;
        }

        BigInteger m = e.divide(u1.modPow(sk[4],pp.get("q"))).mod(pp.get("q"));
        return m;
    }

    private BigInteger hashByteToBigInteger(byte[] message, BigInteger n) {
        MessageDigest md = null;
        try {
            md = MessageDigest.getInstance("SHA-256");//
            md.update(message);
            byte[] byteBuffer = md.digest();
            BigInteger res= new BigInteger(1, byteBuffer);
            res = res.mod(n);
            return res;
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    public static void main(String[] args){
        BigInteger m;
        while (true) {
            Random rnd = new Random();
            m = BigInteger.probablePrime(512, rnd);
            if (m.equals(BigInteger.valueOf(1)) == false) {
                break;
            }
        }
        CSE cse = new CSE();
        cse.setup();
        cse.keyGen();
//        BigInteger[] c = cse.Enc(cse.pk,m);
//        BigInteger rem = cse.Dec(cse.sk,c);
//        boolean re = rem.equals(m);
    }
}
