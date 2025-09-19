package fsedit.pes;

import basic.access.AccessControlEngine;
import basic.access.AccessControlParameter;
import basic.access.UnsatisfiedAccessControlException;
import basic.access.lsss.lw10.LSSSLW10Engine;
import basic.access.parser.ParserUtils;
import basic.access.parser.PolicySyntaxException;
import basic.utils.PairingUtils;
import com.alibaba.fastjson.JSONObject;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.*;

public class PES_guava {
    AccessControlEngine accessControlEngine = LSSSLW10Engine.getInstance();
    AccessControlParameter encrypt_accessControlParameter;
    AccessControlParameter sign_accessControlParameter;
    public Element[] msk;
    public Element[] tk;
    public Map<Element,String> st;
    BloomFilter_guava bloomFilter;

    public Element[] getMsk() {
        return msk;
    }

    public Element[] getTk() {
        return tk;
    }

    public Map<Element,String> getSt() {
        return st;
    }

    public PESPublicKey setup(Pairing pairing, String[] U, Element g, Element h, int expectedInsertions, double fpp) {
        Element alpha = pairing.getZr().newRandomElement().getImmutable();
        Element a = pairing.getZr().newRandomElement().getImmutable();
        Element b = pairing.getZr().newRandomElement().getImmutable();
        bloomFilter = new BloomFilter_guava(expectedInsertions,fpp);
        Map<String, Element> vx = new HashMap<>();
        for (String x : U) {
            vx.put(x, pairing.getG1().newRandomElement().getImmutable());
        }

        Element[] ui = new Element[bloomFilter.getNumBits()];
        for (int i = 0; i < ui.length; i++) {
            ui[i] = pairing.getG1().newRandomElement().getImmutable();
        }
        Element g1 = pairing.getG1().newRandomElement().getImmutable();
        Element g2 = pairing.getG1().newRandomElement().getImmutable();
        int L = 160;//use sha-1
        Element[] f = new Element[L + 1];
        for (int i = 0; i < L + 1; i++) {
            f[i] = pairing.getG1().newRandomElement().getImmutable();
        }
        Element e_gh_alpha = pairing.pairing(g, h).powZn(alpha).getImmutable();
        Element ga = g.powZn(a).getImmutable();
        Element gb = g.powZn(b).getImmutable();

        //for trace
        Element k = pairing.getZr().newRandomElement().getImmutable();
        Element k1 = pairing.getZr().newRandomElement().getImmutable();
        Element k2 = pairing.getZr().newRandomElement().getImmutable();
        Element u = g.powZn(k2).getImmutable();
        Element v = g.powZn(k1).getImmutable();
        Element g3 = g.powZn(k1.mul(k2)).getImmutable();
        Element w = h.powZn(k).getImmutable();
        PESPublicKey mpk = new PESPublicKey(pairing, g, h, e_gh_alpha, ga, gb, vx, ui, g1, g2, f, null,g3,u,v,w);


        Element[] msk = new Element[]{g.powZn(alpha).getImmutable(),k};
        this.msk = msk;
        this.tk = new Element[]{k1,k2};
        this.st = new HashMap<>();
        return mpk;
    }
    Element t111;
    public PESAttributeKey keygen(PESPublicKey mpk, Element[] msk, String[] S,String id) {
        Pairing pairing = mpk.getPairing();
        Element t = pairing.getZr().newRandomElement().getImmutable();
//        t111=t;
        Element D = msk[0].mul((mpk.getGa().mul(mpk.getGb())).powZn(t)).getImmutable();
        Element D0 = mpk.getH().powZn(t).getImmutable();
        //for trace
        Element x1 = PairingUtils.MapByteArrayToGroup(pairing, D0.toBytes(), PairingUtils.PairingGroupType.Zr);
        Element K = mpk.getG().powZn(msk[1].add(x1).invert()).getImmutable();

        Element K0 = mpk.getG().powZn(t).getImmutable();
        Map<String, Element> Dx = new HashMap<>();
        for (String x : S) {
            Dx.put(x, mpk.getVx().get(x).powZn(t).getImmutable());
        }
        Element[] Ki = new Element[mpk.getUi().length];
        for (int i = 0; i < Ki.length; i++) {
            Ki[i] = mpk.getUi()[i].powZn(t).getImmutable();
        }
        BitSet B = new BitSet(bloomFilter.getNumBits());
        PESAttributeKey aks = new PESAttributeKey(S, D, D0, K, K0, Dx, Ki, B);
        this.st.put(K,id);
        return aks;
    }

    public PESCiphertext enc(PESPublicKey mpk, Element m, String accessPolicy) throws PolicySyntaxException {
        Pairing pairing = mpk.getPairing();
        int[][] accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(accessPolicy);
        String[] attrs = ParserUtils.GenerateRhos(accessPolicy);
        AccessControlParameter accessControlParameter = accessControlEngine.generateAccessControl(accessPolicyIntArrays, attrs);
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Map<String, Element> lambdas = accessControlEngine.secretSharing(pairing, s, accessControlParameter);
        Element C = m.mul(mpk.getE_gh_alpha().powZn(s)).getImmutable();
        Element C0 = mpk.getH().powZn(s).getImmutable();
        Map<String, Element> Ci = new HashMap<>();
        byte[][] byteCi = new byte[lambdas.size()][];
        int j = 0;
        Element gab = mpk.getGa().mul(mpk.getGb()).getImmutable();
        for (String x : lambdas.keySet()) {
            Element tmp = gab.powZn(lambdas.get(x)).getImmutable();
            tmp = tmp.mul(mpk.getVx().get(x).powZn(s.negate())).getImmutable();
            Ci.put(x, tmp);
            byteCi[j++] = tmp.toBytes();
        }
        JSONObject H0Msg = new JSONObject();
        H0Msg.put("policy", accessPolicy);
        H0Msg.put("C", C.toBytes());
        H0Msg.put("C0", C0.toBytes());
        H0Msg.put("Ci", byteCi);
        String H0Msg1 = H0Msg.toString();
        Element phi = PairingUtils.MapByteArrayToGroup(pairing, H0Msg1.getBytes(), PairingUtils.PairingGroupType.Zr);
        Element Cp = H2(mpk, phi).powZn(s).getImmutable();
        PESCiphertext ct = new PESCiphertext(m, accessPolicy, C, C0, Ci, Cp);
        ct.setAccessControlParameter(accessControlParameter);
        return ct;
    }

    public Element dec(PESPublicKey mpk, PESCiphertext ct, PESAttributeKey aks) throws UnsatisfiedAccessControlException {
        Pairing pairing = mpk.getPairing();
        JSONObject H0Msg = new JSONObject();
        H0Msg.put("policy", ct.getPolicy());
        H0Msg.put("C", ct.getByteC());
        H0Msg.put("C0", ct.getByteC0());
        H0Msg.put("Ci", ct.getByteCi());
        String H0Msg1 = H0Msg.toString();
        Element phi = PairingUtils.MapByteArrayToGroup(pairing, H0Msg1.getBytes(), PairingUtils.PairingGroupType.Zr);
        Element H2phi = H2(mpk, phi).getImmutable();
        Element e_C0_H2 = pairing.pairing(H2phi, ct.getC0()).getImmutable();
        Element e_Cp_h = pairing.pairing(ct.getCp(), mpk.getH()).getImmutable();
        Boolean res1 = e_C0_H2.isEqual(e_Cp_h);
        if (!res1) {
            System.out.println("PES CCA2 error");
        }
        Element e_C0_D = pairing.pairing(aks.getD(), ct.getC0()).getImmutable();
        Map<String, Element> omega = accessControlEngine.reconstructOmegas(pairing, aks.getS(), ct.getAccessControlParameter());
        Element temp = pairing.getGT().newOneElement().getImmutable();
        Set<String> keyAttrSet = new HashSet<>(Arrays.asList(aks.getS()));
        Element zero = pairing.getZr().newZeroElement().getImmutable();
        for (String x : omega.keySet()) {
            if(!omega.get(x).isEqual(zero)){
                Element t1 = pairing.pairing(ct.getCi().get(x), aks.getD0()).getImmutable();
                Element t2 = pairing.pairing(aks.getDx().get(x), ct.getC0()).getImmutable();
                temp = temp.mul( (t1.mul(t2)).powZn(omega.get(x)) ).getImmutable();
            }
        }

        Element A0 = e_C0_D.div(temp).getImmutable();
        Element decM = ct.getC().div(A0).getImmutable();
        if (!ct.getM().isEqual(decM)) {
            System.out.println("PES decrypt fail");
        }
//        else {
//            System.out.println("PES decrypt success");
//        }
        return decM;
    }
    Element tp111;
    public PESSignature sign(PESPublicKey mpk, String m, String signPolicy, PESAttributeKey aks) throws PolicySyntaxException, UnsatisfiedAccessControlException {
        Pairing pairing = mpk.getPairing();
        Boolean re=bloomFilter.mightContain(m.getBytes(),aks.getB());
        if (re) {
            System.out.println("======the message has been punctured======");
            return null;
        }
        List<Integer> res = bloomFilter.hash(m.getBytes());
        int epsilon = res.get(0);
        for (int i = 1; i < res.size(); i++) {
            if (res.get(i) < epsilon) {
                epsilon = res.get(i);
            }
        }
        //for trace
        Element a1 =  pairing.getZr().newRandomElement().getImmutable();
        Element a2 =  pairing.getZr().newRandomElement().getImmutable();
        Element T1 = mpk.getU().powZn(a1).getImmutable();
        Element T2 = mpk.getV().powZn(a2).getImmutable();
        Element T3 = aks.getK().mul(mpk.getG3().powZn(a1.add(a2))).getImmutable();
        Element x1 = PairingUtils.MapByteArrayToGroup(pairing, aks.getD0().toBytes(), PairingUtils.PairingGroupType.Zr);
        Element delta1 = x1.mul(a1).getImmutable();
        Element delta2 = x1.mul(a2).getImmutable();
        Element r1 =  pairing.getZr().newRandomElement().getImmutable();
        Element r2 =  pairing.getZr().newRandomElement().getImmutable();
        Element r3 =  pairing.getZr().newRandomElement().getImmutable();
        Element r4 =  pairing.getZr().newRandomElement().getImmutable();
        Element r5 =  pairing.getZr().newRandomElement().getImmutable();
        Element R1 = mpk.getU().powZn(r1).getImmutable();
        Element R2 = mpk.getV().powZn(r2).getImmutable();
        Element R3 = pairing.pairing(T3,mpk.getH()).powZn(r3)
                .mul(pairing.pairing(mpk.getG3(),mpk.getW()).powZn(r1.add(r2).negate()))
                .mul(pairing.pairing(mpk.getG3(),mpk.getH()).powZn(r4.add(r5).negate()))
                .getImmutable();
        Element R4 = T1.powZn(r3).mul(mpk.getU().powZn(r4.negate())).getImmutable();
        Element R5 = T2.powZn(r3).mul(mpk.getV().powZn(r5.negate())).getImmutable();
//
        JSONObject H1Msg = new JSONObject();
        H1Msg.put("m", m);
        H1Msg.put("policy", signPolicy);
        H1Msg.put("epsilon", epsilon);
        H1Msg.put("T1",T1.toBytes());
        H1Msg.put("T2",T2.toBytes());
        H1Msg.put("T3",T3.toBytes());
        H1Msg.put("R1",R1.toBytes());
        H1Msg.put("R2",R2.toBytes());
        H1Msg.put("R3",R3.toBytes());
        H1Msg.put("R4",R4.toBytes());
        H1Msg.put("R5",R5.toBytes());

        String H1Msg1 = H1Msg.toString();
        int[] phi = H1(H1Msg1.getBytes());
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element tp = pairing.getZr().newRandomElement().getImmutable();
//        tp111=tp;
        Element X = mpk.getH().powZn(r).getImmutable();
        Element Y = mpk.getG().powZn(r).getImmutable();
        Element Dp = aks.getD().mul((mpk.getGa().mul(mpk.getGb())).powZn(tp)).getImmutable();
        Element H3phi = H3(mpk, phi).getImmutable();

        //for trace
        Element d = PairingUtils.MapByteArrayToGroup(pairing, H1Msg1.toString().getBytes(), PairingUtils.PairingGroupType.Zr);
        Element s1 =r1.add(d.mul(a1)).getImmutable();
        Element s2 =r2.add(d.mul(a2)).getImmutable();
        Element s3 =r3.add(d.mul(x1)).getImmutable();
        Element s4 =r4.add(d.mul(delta1)).getImmutable();
        Element s5 =r5.add(d.mul(delta2)).getImmutable();

        Element Z = Dp.mul(H3phi.powZn(r)).getImmutable();
        Element X0 = aks.getD0().mul(mpk.getH().powZn(tp)).getImmutable();
        Element Y0 = aks.getK0().mul(mpk.getG().powZn(tp)).getImmutable();
        Element Z0 = aks.getKi()[epsilon].mul(mpk.getUi()[epsilon].powZn(tp)).getImmutable();
        Map<String, Element> Dxp = new HashMap<>();
        for (String x : aks.getDx().keySet()) {
            Dxp.put(x, aks.getDx().get(x).mul(mpk.getVx().get(x).powZn(tp)).getImmutable());
        }
        Element rp = pairing.getZr().newRandomElement().getImmutable();
        int[][] sign_accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(signPolicy);
        String[] sign_attrs = ParserUtils.GenerateRhos(signPolicy);
        AccessControlParameter accessControlParameter = accessControlEngine.generateAccessControl(sign_accessPolicyIntArrays, sign_attrs);
        Map<String, Element> sign_omega = accessControlEngine.reconstructOmegas(pairing, aks.getS(), accessControlParameter);
        Map<String, Element> Xi = new HashMap<>();
        Map<String, Element> Yi = new HashMap<>();
        Map<String, Element> Zi = new HashMap<>();
        Element wi = pairing.getZr().newZeroElement().getImmutable();
//        Element wi;
        for (String x : sign_omega.keySet()) {
//            wi = pairing.getZr().newRandomElement().getImmutable();
            Xi.put(x, X0.powZn(sign_omega.get(x)).mul(mpk.getH().powZn(wi.mulZn(rp))).getImmutable());
            Yi.put(x, Y0.powZn(sign_omega.get(x)).mul(mpk.getG().powZn(wi.mulZn(rp))).getImmutable());
            Zi.put(x, Dxp.get(x).powZn(sign_omega.get(x)).mul(mpk.getVx().get(x).powZn(wi.mulZn(rp))).getImmutable());
        }
        Map<String, Element> tds = new HashMap<>();
        tds.put("T1",T1);
        tds.put("T2",T2);
        tds.put("T3",T3);
        tds.put("d",d);
        tds.put("s1",s1);
        tds.put("s2",s2);
        tds.put("s3",s3);
        tds.put("s4",s4);
        tds.put("s5",s5);
        PESSignature sigma = new PESSignature(m, epsilon, X, Y, Z, X0, Y0, Z0, Xi, Yi, Zi,tds);
        sigma.setAccessControlParameter(accessControlParameter);
        return sigma;
    }

    public PESAttributeKey puncture(PESPublicKey mpk, String m, PESAttributeKey aks) {
        PESAttributeKey res = aks;
        List<Integer> index = bloomFilter.put(m.getBytes(),res.getB());
        Element[] Ki = res.getKi();
        byte[][] byteKi = res.getByteKi();
        for (int i = 0; i < index.size(); i++) {
            Ki[index.get(i)] = null;
            byteKi[index.get(i)] = null;
        }
        res.setKi(Ki);
        res.setByteKi(byteKi);
        return res;
    }

    public Boolean verify(PESPublicKey mpk, String signPolicy, PESSignature sigma) throws PolicySyntaxException {
        Pairing pairing = mpk.getPairing();
        List<Integer> res = bloomFilter.hash(sigma.getM().getBytes());
        Boolean res0 = false;
        for (int i = 1; i < res.size(); i++) {
            if (res.get(i) == sigma.getElpson()) {
                res0 = true;
                break;
            }
        }
        if (!res0) {
            System.out.println("PES verify error 0");
            return false;
        }
        Element e_Z0_h = pairing.pairing(sigma.getZ0(), mpk.getH()).getImmutable();
        Element one = pairing.getZr().newOneElement().getImmutable();
        Element Ve = pairing.pairing(mpk.getGa().mul( mpk.getUi()[sigma.getElpson()].powZn(one.negate()) ), sigma.getX0()).getImmutable();
        Ve=Ve.mul(e_Z0_h).getImmutable();
//        Boolean ttt1 =Ve.isEqual(pairing.pairing(mpk.getGa(),mpk.getH()).powZn(t111.add(tp111)));

        Boolean res1 = pairing.pairing(mpk.getG(), sigma.getX0()).isEqual(pairing.pairing(sigma.getY0(), mpk.getH()));
        Boolean res2 = pairing.pairing(mpk.getG(), sigma.getX()).isEqual(pairing.pairing(sigma.getY(), mpk.getH()));

        Boolean res3 = true;
//        Element in1 = mpk.getG().getImmutable();
//        PairingPreProcessing ppp = pairing.pairing(in1);
        for (String x : sigma.getXi().keySet()) {
//            Boolean tmp = ppp.pairing( sigma.getXi().get(x)).isEqual(pairing.pairing(sigma.getYi().get(x), mpk.getH()));
            Boolean tmp = pairing.pairing(mpk.getG(), sigma.getXi().get(x)).isEqual(pairing.pairing(sigma.getYi().get(x), mpk.getH()));
            if (!tmp) {
                break;
            }
        }
        if (!res1 || !res2|| !res3) {
            System.out.println("PES verify error 1 or 2 or 3");
            return false;
        }
        Element s = pairing.getZr().newOneElement().getImmutable();
        Map<String, Element> lambdas = accessControlEngine.secretSharing(pairing, s, sigma.getAccessControlParameter());
        Element V0 = pairing.getGT().newOneElement().getImmutable();
        for (String x : lambdas.keySet()) {
            Element tmp = mpk.getGb().powZn(lambdas.get(x)).mul(mpk.getVx().get(x).powZn(one.negate())).getImmutable();
            Element t1 = pairing.pairing(tmp, sigma.getXi().get(x)).getImmutable();
            Element t2 = pairing.pairing(sigma.getZi().get(x), mpk.getH()).getImmutable();
            V0 = V0.mul( t1.mul(t2) ).getImmutable();
        }

        //trace
        Element R1 = mpk.getU().powZn(sigma.getTds().get("s1")).mul(sigma.getTds().get("T1").powZn(sigma.getTds().get("d").negate())).getImmutable();
        Element R2 = mpk.getV().powZn(sigma.getTds().get("s2")).mul(sigma.getTds().get("T2").powZn(sigma.getTds().get("d").negate())).getImmutable();
        Element R3 = pairing.pairing(sigma.getTds().get("T3"),mpk.getH()).powZn(sigma.getTds().get("s3"))
                .mul(pairing.pairing(mpk.getG3(),mpk.getW()).powZn(sigma.getTds().get("s1").add(sigma.getTds().get("s2")).negate()))
                .mul(pairing.pairing(mpk.getG3(),mpk.getH()).powZn(sigma.getTds().get("s4").add(sigma.getTds().get("s5")).negate()))
                .mul(pairing.pairing(sigma.getTds().get("T3"),mpk.getW()).div(pairing.pairing(mpk.getG(),mpk.getH())).powZn(sigma.getTds().get("d"))).getImmutable();

        Element R4 = mpk.getU().powZn(sigma.getTds().get("s4").negate()).mul(sigma.getTds().get("T1").powZn(sigma.getTds().get("s3"))).getImmutable();
        Element R5 = mpk.getV().powZn(sigma.getTds().get("s5").negate()).mul(sigma.getTds().get("T2").powZn(sigma.getTds().get("s3"))).getImmutable();
//        Boolean ttt  =V0.isEqual(pairing.pairing(mpk.getGb(),mpk.getH()).powZn(t111.add(tp111)));
        JSONObject H1Msg = new JSONObject();
        H1Msg.put("m", sigma.getM());
        H1Msg.put("policy", signPolicy);
        H1Msg.put("epsilon", sigma.getElpson());
        H1Msg.put("T1",sigma.getTds().get("T1").toBytes());
        H1Msg.put("T2",sigma.getTds().get("T2").toBytes());
        H1Msg.put("T3",sigma.getTds().get("T3").toBytes());
        H1Msg.put("R1",R1.toBytes());
        H1Msg.put("R2",R2.toBytes());
        H1Msg.put("R3",R3.toBytes());
        H1Msg.put("R4",R4.toBytes());
        H1Msg.put("R5",R5.toBytes());
        String H1Msg1 = H1Msg.toString();
        int[] phi = H1(H1Msg1.getBytes());
        Element H3phi = H3(mpk, phi).getImmutable();

        Element A1 = pairing.pairing(sigma.getZ(), mpk.getH()).getImmutable();
        Element temp = Ve.mul(V0).mul(pairing.pairing(H3phi, sigma.getX())).getImmutable();
        A1 = A1.div(temp).getImmutable();
        Boolean res4 = A1.isEqual(mpk.getE_gh_alpha());
        if (!res4) {
            System.out.println("PES verify error 4");
        }
        Element d = PairingUtils.MapByteArrayToGroup(pairing, H1Msg1.toString().getBytes(), PairingUtils.PairingGroupType.Zr);
        if(!d.isEqual(sigma.getTds().get("d"))){
            System.out.println("PES verify trace error");
        }
//        else {
//            System.out.println("PES verify success");
//        }
        return res4;
    }


    public String trace(PESPublicKey mpk, Element[]tk, Map<Element,String> st, PESSignature sigma) {
        Element K = sigma.getTds().get("T3").div(sigma.getTds().get("T1").powZn(tk[0]).mul(sigma.getTds().get("T2").powZn(tk[1]))).getImmutable();
        String id = st.get(K);
        return id;

    }


    public Element H3(PESPublicKey mpk, int[] m) {
        Pairing pairing = mpk.getPairing();
        Element[] f = mpk.getF();
        Element tempY = f[0].getImmutable();
        for (int i = 1; i < f.length; i++) {
            tempY = tempY.mul(f[i].powZn(pairing.getZr().newElement(m[i]))).getImmutable();
        }
        return tempY;
    }

    public int[] H1(byte[] m) {
        byte[] H2temp = PairingUtils.hash(m);
        int[] J = byteToBit(H2temp);
        return J;
    }

    public Element H2(PESPublicKey mpk, Element elpson) {
        Element res = (mpk.getG1().powZn(elpson)).mul(mpk.getG2()).getImmutable();
        return res;
    }

    public int[] byteToBit(byte[] byteMsg) {
        int[] re = new int[byteMsg.length * 8];
        int num = 0;
        for (int i = 0; i < byteMsg.length; i++) {
            for (int j = 7; j >= 0; j--) {
                re[num++] = ((byteMsg[i] >> j) & 0x1);
            }
        }
        return re;
    }

    public static void main(String[] args) {
        Pairing pairing = PairingFactory.getPairing("params/MNT224.properties");

        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();

        String[] U = new String[]{"1", "2", "3", "4"};
        String[] S = new String[]{"1", "2", "3"};
        String signPolicy = "1 and 2 and 3";
        String encryptPolicy = "1 and 2 and 3";

        PES_guava pes = new PES_guava();
        int expectedInsertions=1000;
        double fpp=0.001;

        PESPublicKey mpk = pes.setup(pairing, U, g, h, expectedInsertions,fpp);
        Element[] msk = pes.msk;
        PESAttributeKey aks = pes.keygen(mpk, msk, S,"id1");
        Element m = pairing.getGT().newRandomElement().getImmutable();
        try {
            PESCiphertext ct = pes.enc(mpk, m, encryptPolicy);
            Element decM = pes.dec(mpk, ct, aks);
            String sm = "hello world";
            PESSignature sigma = pes.sign(mpk, sm, signPolicy, aks);
            Boolean res = pes.verify(mpk, signPolicy, sigma);
            pes.trace(mpk,pes.tk,pes.st,sigma);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

}
