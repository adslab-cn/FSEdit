package fceds.CPABE;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

public class FAME {
    private static final int DLIN = 2;
    public FAMEPubKey pk;
    FAMEMasterKey msk;
    Field G, H, GT, Zr;
    Pairing curveParams;
//    byte[] orignMsg;

    //测试
    public FAME(Pairing curveParams, Field G1, Field G2, Field GT, Field Zr) {
        // Load parameters to RAM:
        pk = new FAMEPubKey();
        // For convenience:
        this.G = G1;//群G
        this.H = G2;
        this.GT = GT;//群GT
        this.Zr = Zr;//选随机数
        this.curveParams = curveParams;
    }

    // Generates public key and master secret key.
    /*
    ArrayList<Element> A  a1 a2
    ArrayList<Element> B  b1 b2
    ArrayList<Element> k  d1, d2, d3
    ArrayList<Element> g_k  g^d1,g^d2,g^d3
     ArrayList<Element> h_A  h^a1,h^a2,h
     ArrayList<Element> e_gh_kA  T1,T2
     */
    public FAMEMasterKey setup(ArrayList<Element> A,ArrayList<Element> B,ArrayList<Element> k,
                               ArrayList<Element> g_k, ArrayList<Element> h_A,ArrayList<Element> e_gh_kA,
                               Element g,Element h) {
        // generate two instances of the k-linear assumption
        // the public key
        pk.setH(h);
        pk.setH_A(h_A);
        pk.setE_gh_kA(e_gh_kA);
        // the master secret key
        FAMEMasterKey msk = new FAMEMasterKey();
        msk.setG(g);
        msk.setH(h);
        msk.setG_k(g_k);
        msk.setA(A);
        msk.setB(B);
        this.msk = msk;
        return msk;
    }

    /**
     * used for SP-ABSC
     * @param g
     * @param h
     * @return
     */
    public FAMEMasterKey setup(Pairing pairing,Element g,Element h) {
        // generate two instances of the k-linear assumption
        // the public key
        pk.setH(h);
        ArrayList<Element> a = new ArrayList<>();
        ArrayList<Element> b = new ArrayList<>();
        Element[] d = new Element[3];
        ArrayList<Element> g_d = new ArrayList<>();
        ArrayList<Element> h_a = new ArrayList<>();
        for(int i=0;i<2;i++){
            Element tmpa = pairing.getZr().newRandomElement().getImmutable();
            a.add(tmpa);
//            a.set(i,tmpa);
            Element tmpb= pairing.getZr().newRandomElement().getImmutable();
            b.add(tmpb);
//            b.set(i,tmpb);
            d[i] = pairing.getZr().newRandomElement().getImmutable();

            h_a.add( h.powZn(tmpa).getImmutable() );
            g_d.add( g.powZn(d[i]).getImmutable() );
        }
        h_a.add(h);
        d[2] = pairing.getZr().newRandomElement().getImmutable();
        g_d.add( g.powZn(d[2]).getImmutable() );
        ArrayList<Element> e_gh_kA = new ArrayList<>();
        Element e_g_h = pairing.pairing(g,h).getImmutable();
        for(int i=0;i<2;i++){
            e_gh_kA.add( e_g_h.powZn( d[i].mul( a.get(i) ).add( d[2] )  ).getImmutable() );
        }
        pk.setH_A(h_a);
        pk.setE_gh_kA(e_gh_kA);
        // the master secret key
        FAMEMasterKey msk = new FAMEMasterKey();
        msk.setG(g);
        msk.setH(h);
        msk.setG_k(g_d);
        msk.setA(a);
        msk.setB(b);
        this.msk = msk;
        return msk;
    }

    // Generate a key for a list of attributes.
    public FAMESecretKey keygen(Pairing pairing,FAMEMasterKey msk,String [] attrs) throws NoSuchAlgorithmException {
        // pick randomness
        ArrayList<Element> r = new ArrayList<>();
        Element sum = pairing.getZr().newZeroElement().getImmutable();
        for (int i=0; i<DLIN; i++) {
            Element rand = pairing.getZr().newRandomElement().getImmutable();
            r.add(rand);
            sum.add(rand);
        }
        // compute the [Br]_2 term
        // first compute just Br as it will be used later too
        ArrayList<Element> Br = new ArrayList<>();
        for (int i=0; i<DLIN; i++) {
            Element Bri = msk.getB().get(i).mul(r.get(i)).getImmutable();
            Br.add(Bri);
        }
        Br.add(sum);    // the last term is r1 + r2

        // now compute [Br]_2
        ArrayList<Element> K_0 = new ArrayList<>();
        for (int i=0; i<DLIN+1; i++) {
            Element hBr = msk.getH().powZn(Br.get(i)).getImmutable();
            K_0.add(hBr);
        }

        // compute [W_1 Br]_1, ...
        Map<String, ArrayList<Element>> K = new HashMap<>();
        ArrayList<Element> A = msk.getA();
        Element g = msk.getG();
        for (String attr: attrs) {
            ArrayList<Element> key = new ArrayList<>();
            Element sigma_attr = pairing.getZr().newRandomElement().getImmutable();
            for (int t=0; t<DLIN; t++) {
                Element prod = pairing.getG1().newOneElement().getImmutable();
                Element a_t = A.get(t);
                for (int l=0; l<DLIN+1; l++) {
                    String input_for_hash = attr + l + t;
                    //System.out.println("input_for_hash: "+input_for_hash);
                    Element hashed = pairing.getG1().newElement();
                    elementFromString(hashed, input_for_hash);  // H(y1t)

//                    Element hashed =PairingUtils.MapByteArrayToGroup(curveParams, input_for_hash.getBytes(), PairingUtils.PairingGroupType.G1);

                    Element br_at = Br.get(l);      // b1*r1
                    br_at = br_at.div(a_t).getImmutable();                             // b1*r1/at
                    hashed = hashed.powZn(br_at).getImmutable();                        // H(y1t) ^ (b1*r1/at)
                    prod =prod.mul(hashed).getImmutable();
                }
                Element sigma_attr_at = sigma_attr;
                sigma_attr_at = sigma_attr_at.div(a_t).getImmutable();                         // σ'/a_t
                Element g_sigma_attr_at = g;
                g_sigma_attr_at = g_sigma_attr_at.powZn(sigma_attr_at).getImmutable();           // g ^ (σ'/a_t)
                prod = prod.mul(g_sigma_attr_at).getImmutable();                      // prod *= (g ^ (σ'/a_t))
                key.add(prod);
            }
            Element minus_sigma_attr = sigma_attr;
            minus_sigma_attr = minus_sigma_attr.mul(-1).getImmutable();                           // -σ
            key.add( g.powZn(minus_sigma_attr).getImmutable() );     // g ^ (-σ)
            K.put(attr, key);
        }

        // compute [k + VBr]_1
        ArrayList<Element> Kp = new ArrayList<>();
        ArrayList<Element> g_k = msk.getG_k();
        Element sigma = pairing.getZr().newRandomElement().getImmutable();
        for (int t=0; t<DLIN; t++) {
            Element prod = g_k.get(t);
            Element a_t = A.get(t);
            for (int l=0; l<DLIN+1; l++) {
                String input_for_hash = "01" + l + t;
                //System.out.println("input_for_hash (01): "+input_for_hash);
                Element hashed = pairing.getG1().newElement();
                elementFromString(hashed, input_for_hash);
//                Element hashed =PairingUtils.MapByteArrayToGroup(curveParams, input_for_hash.getBytes(), PairingUtils.PairingGroupType.G1);
                Element br_at = Br.get(l);          // Br[l]
                br_at = br_at.div(a_t).getImmutable();                                 // Br[l] / a_t
                hashed = hashed.powZn(br_at).getImmutable();                            // H(01lt) ^ (Br[l] / a_t)
                prod = prod.mul(hashed).getImmutable();                               // prod *= H(01lt) ^ (Br[l] / a_t)
            }
            Element sigma_div_at = sigma;
            sigma_div_at = sigma_div_at.div(a_t).getImmutable();
            Element g_pow_sigma_div_at = g;
            g_pow_sigma_div_at = g_pow_sigma_div_at.powZn(sigma_div_at).getImmutable();
            prod = prod.mul(g_pow_sigma_div_at).getImmutable();
            Kp.add(prod);
        }
        Element minus_sigma = sigma;
        minus_sigma = minus_sigma.mul(-1).getImmutable();
        Element g_minus_sigma = g;
        g_minus_sigma = g_minus_sigma.powZn(minus_sigma).getImmutable();
        Element g_k_DLIN = g_k.get(DLIN);
        g_k_DLIN = g_k_DLIN.mul(g_minus_sigma).getImmutable();                    // g^d3 * g^(-σ)
        Kp.add(g_k_DLIN);
        // return secret key
        FAMESecretKey skey = new FAMESecretKey();
        skey.setK_0(K_0);
        skey.setK(K);
        skey.setKp(Kp);
        return skey;

    }

    public FAMECipherText encrypt(Pairing pairing,String policy_str, byte[] plaintext) throws Exception {
//        this.orignMsg = plaintext;
        // generate intermediate AES key:
        Element msg = pairing.getGT().newRandomElement().getImmutable();

        //System.out.println("Encryption AES Key: " + msg.toBigInteger());
        // MSP:
        long begin = System.currentTimeMillis();
        Map<String, int[]> msp = MSP.convert_policy_to_msp(policy_str);
        long end = System.currentTimeMillis();
        System.out.println("msp time: "+(end-begin));
        int num_cols = msp.size();      // FIXME: not always true

        //System.out.println("longest row is: "+num_cols);
        // pick randomness
        ArrayList<Element> s = new ArrayList<>();
        Element sum = pairing.getZr().newZeroElement().getImmutable();
        for (int i=0; i<DLIN; i++) {
            Element rand = pairing.getZr().newRandomElement().getImmutable();
            s.add(rand);
            sum = sum.add(rand).getImmutable();
        }
        // compute the [As]_2 term
        ArrayList<Element> C_0 = new ArrayList<>();
        ArrayList<Element> h_A = pk.getH_A();
        for (int i=0; i<DLIN; i++) {
            Element hAs = h_A.get(i);
            hAs = hAs.powZn(s.get(i)).getImmutable();
            C_0.add(hAs);
        }
        Element hADLIN = h_A.get(DLIN);
        hADLIN = hADLIN.powZn(sum).getImmutable();
        C_0.add(hADLIN);
        // compute the [(V^T As||U^T_2 As||...) M^T_i + W^T_i As]_1 terms
        // pre-compute hashes
        begin = System.currentTimeMillis();
        ArrayList<ArrayList<ArrayList<Element>>> hash_table = new ArrayList<>();//计算所有的H（ojlt）
        for (int j=0; j<num_cols; j++) {
            ArrayList<ArrayList<Element>> x = new ArrayList<>();
            String input_for_hash1 = "0" + (j+1);
            for (int l=0; l<DLIN+1; l++) {
                ArrayList<Element> y = new ArrayList<>();
                String input_for_hash2 = input_for_hash1 + l;
                for (int t=0; t<DLIN; t++) {
                    String input_for_hash3 = input_for_hash2 + t;
                    //System.out.println("enc - input_for_hash3: "+input_for_hash3);
                    Element hashed_value = pairing.getG1().newElement();
                    elementFromString(hashed_value, input_for_hash3);
                    y.add(hashed_value.getImmutable());
                }
                x.add(y);
            }
            hash_table.add(x);
        }

        Map<String, ArrayList<Element>> C = new HashMap<>();
        for (Map.Entry<String, int []> entry : msp.entrySet()){
            String attr = entry.getKey();
            int [] row = entry.getValue();
            ArrayList<Element> ct = new ArrayList<>();
            String attr_stripped = attr;    // no need
            for (int l=0; l<DLIN+1; l++) {
                Element prod = pairing.getG1().newOneElement().getImmutable();
                int cols = row.length;
                for (int t=0; t<DLIN; t++) {
                    String input_for_hash = attr_stripped + l + t;
                    //System.out.println("enc - input_for_hash: "+input_for_hash);
                    Element prod1 = pairing.getG1().newElement();
                    elementFromString(prod1, input_for_hash);
                    for (int j=0; j<cols; j++) {
                        Element rowj = Zr.newElement(row[j]);
                        Element hash_table_jlt = hash_table.get(j).get(l).get(t);
                        hash_table_jlt = hash_table_jlt.powZn(rowj).getImmutable();
                        prod1 = prod1.mul(hash_table_jlt).getImmutable();
                    }
                    Element prod_pow_s = prod1.duplicate();
                    prod_pow_s = prod_pow_s.powZn(s.get(t)).getImmutable();
                    prod = prod.mul(prod_pow_s).getImmutable();
                }
                ct.add(prod);
            }
            C.put(attr, ct);
        }
        end = System.currentTimeMillis();
        System.out.println("ct il time: "+(end-begin));
        // compute the e(g, h)^(k^T As) . m term
        Element Cp = pairing.getGT().newOneElement().getImmutable();
        for (int i=0; i<DLIN; i++) {
            Element e_gh_kA_pow_s = pk.getE_gh_kA().get(i).getImmutable();
            e_gh_kA_pow_s = e_gh_kA_pow_s.powZn(s.get(i)).getImmutable();
            Cp = Cp.mul(e_gh_kA_pow_s).getImmutable();
        }
        Cp = Cp.mul(msg).getImmutable();
        // encrypted message:
        FAMECipherText cipherText = new FAMECipherText();
        cipherText.setPolicy_str(policy_str);
        cipherText.setC_0(C_0);
        cipherText.setC(C);
        cipherText.setCp(Cp);
//        byte[] aesBuf = AESCoder.encrypt(msg.toBytes(), plaintext); // AES encrypt
//        cipherText.setAesBuf(aesBuf);
        cipherText.setAesKey(msg);
        //在TDSC中需要添加H1(rd, P)

        return cipherText;

    }

    public byte[] decrypt(Pairing pairing,FAMESecretKey key, FAMECipherText ctxt) throws Exception {
        for (String attr : ctxt.getC().keySet()) {
            if (!key.getK().containsKey(attr)) {
                System.err.println("Policy not satisfied. ("+attr+")");
                System.exit(2);
            }
        }
        // decrypt the intermediate AES key:
        Element prod1_GT = pairing.getGT().newOneElement().getImmutable();
        Element prod2_GT = pairing.getGT().newOneElement().getImmutable();
        for (int i=0; i<DLIN+1; i++) {
            Element prod_H = pairing.getG1().newOneElement().getImmutable();
            Element prod_G = pairing.getG1().newOneElement().getImmutable();
            for (String node : ctxt.getC().keySet()) {
                String attr = node;             // will be useful if MSP is complete
                String attr_stripped = node;    // no need
                prod_H = prod_H.mul(key.getK().get(attr_stripped).get(i)).getImmutable();
                prod_G = prod_G.mul(ctxt.getC().get(attr).get(i)).getImmutable();
                //System.out.println("attr_stripped=\""+attr_stripped+"\", i="+i);
            }
            Element kp_prodH = key.getKp().get(i);
            kp_prodH = kp_prodH.mul(prod_H).getImmutable();
            prod1_GT = prod1_GT.mul(pairing.pairing(kp_prodH, ctxt.getC_0().get(i))).getImmutable();
            prod2_GT = prod2_GT.mul(pairing.pairing(prod_G, key.getK_0().get(i))).getImmutable();
        }
        Element aesKey = ctxt.getCp();
        aesKey = aesKey.mul(prod2_GT).getImmutable();
        aesKey = aesKey.div(prod1_GT).getImmutable();
        if(aesKey.isEqual(ctxt.getAesKey())){
            System.out.println("abe decrypt yes");
        }else {
            System.out.println("abe decrypt no");
            return null;
        }

        // Use the AES key to decrypt the message:
        //System.out.println("Decryption AES Key: " + aesKey.toBigInteger());
//        byte[] decryptmessage = AESCoder.decrypt(aesKey.toBytes(), ctxt.getAesBuf());
//        if(new String(orignMsg).equals(new String((decryptmessage)))){
//            System.out.println("ABE解密成功");
//        }else {
//            System.out.println("ABE解密失败");
//        }
        return aesKey.toBytes();
    }

    private static void elementFromString(Element h, String s)
            throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] digest = md.digest(s.getBytes());
        h.setFromHash(digest, 0, digest.length);
    }

    public void printParameters(FAMEMasterKey msk, FAMESecretKey sk) {
        if (pk != null) {
            System.out.println("============ Public Key Parameters ==============");
            System.out.println("h: "+ pk.getH());
            System.out.println("h_A: "+Arrays.toString(pk.getH_A().toArray()));
            System.out.println("e_gh_kA: "+Arrays.toString(pk.getE_gh_kA().toArray()));
            System.out.println("=================================================\n");
        }
        if (msk != null) {
            System.out.println("============ Master Key Parameters ==============");
            System.out.println("A: "+Arrays.toString(msk.getA().toArray()));
            System.out.println("B: "+Arrays.toString(msk.getB().toArray()));
            System.out.println("h: "+msk.getH());
            System.out.println("g: "+msk.getG());
            System.out.println("g_k: "+Arrays.toString(msk.getG_k().toArray()));
            System.out.println("=================================================\n");
        }
        if (sk != null) {
            System.out.println("============ Secret Key Parameters ==============");
            for (Map.Entry<String, ArrayList<Element>> node: sk.getK().entrySet()) {
                System.out.println("K (key: \""+node.getKey()+"\") - "+ Arrays.toString(node.getValue().toArray()));
            }
            System.out.println("K_0: "+ Arrays.toString(sk.getK_0().toArray()));
            System.out.println("Kp: "+ Arrays.toString(sk.getK_0().toArray()));
            System.out.println("=================================================\n");
        }
    }

}
