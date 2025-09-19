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

public class CES {
    AccessControlEngine accessControlEngine = LSSSLW10Engine.getInstance();
    AccessControlParameter encrypt_accessControlParameter;
    AccessControlParameter sign_accessControlParameter;
    public Element[] msk;

    public Element[] getMsk() {
        return msk;
    }


    public PESPublicKey setup(Pairing pairing, String[] U, Element g, Element h) {
        Element alpha = pairing.getZr().newRandomElement().getImmutable();
        Element a = pairing.getZr().newRandomElement().getImmutable();
        Map<String, Element> vx = new HashMap<>();
        for (String x : U) {
            vx.put(x, pairing.getG1().newRandomElement().getImmutable());
        }

        Element g1 = pairing.getG1().newRandomElement().getImmutable();
        Element g2 = pairing.getG1().newRandomElement().getImmutable();
        int L = 160;//use sha-1
        Element[] f = new Element[L + 1];
        for (int i = 0; i < L + 1; i++) {
            f[i] = pairing.getG1().newRandomElement().getImmutable();
        }
        Element e_gh_alpha = pairing.pairing(g, g).powZn(alpha).getImmutable();
        Element ga = g.powZn(a).getImmutable();

        PESPublicKey mpk = new PESPublicKey(pairing, g, h, e_gh_alpha, ga, null, vx, null, g1, g2, f, null, null, null, null, null);
        Element[] msk = new Element[]{alpha};
        this.msk = msk;
        return mpk;
    }

    Element t111;

    public PESAttributeKey keygen(PESPublicKey mpk, Element[] msk, String[] S, String id) {
        Pairing pairing = mpk.getPairing();
        Element t = pairing.getZr().newRandomElement().getImmutable();
//        t111=t;
        Element D = mpk.getG().powZn(msk[0]).mul(mpk.getGa().powZn(t)).getImmutable();
        Element K0 = mpk.getG().powZn(t).getImmutable();
        Map<String, Element> Dx = new HashMap<>();
        for (String x : S) {
            Dx.put(x, mpk.getVx().get(x).powZn(t).getImmutable());
        }
        PESAttributeKey aks = new PESAttributeKey(S, D, K0, Dx);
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
        Element C0 = mpk.getG().powZn(s).getImmutable();
        Map<String, Element> Ci = new HashMap<>();
        byte[][] byteCi = new byte[lambdas.size()][];
        int j = 0;
        Element gab = mpk.getGa().getImmutable();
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
        Element e_Cp_h = pairing.pairing(ct.getCp(), mpk.getG()).getImmutable();
        Element e_C0_D = pairing.pairing(ct.getC0(), H2phi.mul(aks.getD())).getImmutable();
        Map<String, Element> omega = accessControlEngine.reconstructOmegas(pairing, aks.getS(), ct.getAccessControlParameter());
        Element temp = pairing.getGT().newOneElement().getImmutable();
        Element zero = pairing.getZr().newZeroElement().getImmutable();
        for (String x : omega.keySet()) {
            if (!omega.get(x).isEqual(zero)) {
                Element t1 = pairing.pairing(ct.getCi().get(x), aks.getK0()).getImmutable();
                Element t2 = pairing.pairing(ct.getC0(), aks.getDx().get(x)).getImmutable();
                temp = temp.mul((t1.mul(t2)).powZn(omega.get(x))).getImmutable();
            }
        }

        Element A1 = e_C0_D.div(temp.mul(e_Cp_h)).getImmutable();
        Element decM = ct.getC().div(A1).getImmutable();
        if (!ct.getM().isEqual(decM)) {
            System.out.println("CES decrypt fail");
        }
//        else {
//            System.out.println("PES decrypt success");
//        }
        return decM;
    }

    Element tp111;

    public PESSignature sign(PESPublicKey mpk, String m, String signPolicy, PESAttributeKey aks) throws PolicySyntaxException, UnsatisfiedAccessControlException {
        Pairing pairing = mpk.getPairing();
        JSONObject H1Msg = new JSONObject();
        H1Msg.put("m", m);
        H1Msg.put("policy", signPolicy);

        String H1Msg1 = H1Msg.toString();
        int[] phi = H1(H1Msg1.getBytes());
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element tp = pairing.getZr().newRandomElement().getImmutable();
        ;
        Element Y = mpk.getG().powZn(r).getImmutable();
        Element Dp = aks.getD().mul((mpk.getGa()).powZn(tp)).getImmutable();
        Element H3phi = H3(mpk, phi).getImmutable();
        Element Z = Dp.mul(H3phi.powZn(r)).getImmutable();
        Element Y0 = aks.getK0().mul(mpk.getG().powZn(tp)).getImmutable();
        Map<String, Element> Dxp = new HashMap<>();
        for (String x : aks.getDx().keySet()) {
            Dxp.put(x, aks.getDx().get(x).mul(mpk.getVx().get(x).powZn(tp)).getImmutable());
        }
        Element rp = pairing.getZr().newRandomElement().getImmutable();
        int[][] sign_accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(signPolicy);
        String[] sign_attrs = ParserUtils.GenerateRhos(signPolicy);
        AccessControlParameter accessControlParameter = accessControlEngine.generateAccessControl(sign_accessPolicyIntArrays, sign_attrs);
        Map<String, Element> sign_omega = accessControlEngine.reconstructOmegas(pairing, aks.getS(), accessControlParameter);
        Map<String, Element> Yi = new HashMap<>();
        Map<String, Element> Zi = new HashMap<>();
        Element wi = pairing.getZr().newZeroElement().getImmutable();
        for (String x : sign_omega.keySet()) {
            Yi.put(x, Y0.powZn(sign_omega.get(x)).mul(mpk.getG().powZn(wi.mulZn(rp))).getImmutable());
            Zi.put(x, Dxp.get(x).powZn(sign_omega.get(x)).mul(mpk.getVx().get(x).powZn(wi.mulZn(rp))).getImmutable());
        }
        PESSignature sigma = new PESSignature(m,  Y, Z, Y0,  Yi, Zi);
        sigma.setAccessControlParameter(accessControlParameter);
        return sigma;
    }

    public Boolean verify(PESPublicKey mpk, String signPolicy, PESSignature sigma) throws PolicySyntaxException {
        Pairing pairing = mpk.getPairing();
        Element s = pairing.getZr().newOneElement().getImmutable();
        Map<String, Element> lambdas = accessControlEngine.secretSharing(pairing, s, sigma.getAccessControlParameter());
        Element gs = mpk.getG().powZn(s).getImmutable();
        Element V0 = pairing.getGT().newOneElement().getImmutable();
        for (String x : lambdas.keySet()) {
            Element tmp = mpk.getGa().powZn(lambdas.get(x)).mul(mpk.getVx().get(x).powZn(s.negate())).getImmutable();
            Element t1 = pairing.pairing(tmp, sigma.getYi().get(x)).getImmutable();
            Element t2 = pairing.pairing(gs, sigma.getZi().get(x)).getImmutable();
            V0 = V0.mul(t1.mul(t2)).getImmutable();
        }

        JSONObject H1Msg = new JSONObject();
        H1Msg.put("m", sigma.getM());
        H1Msg.put("policy", signPolicy);
        String H1Msg1 = H1Msg.toString();
        int[] phi = H1(H1Msg1.getBytes());
        Element H3phi = H3(mpk, phi).getImmutable();

        Element A1 = pairing.pairing(gs, sigma.getZ()).getImmutable();
        Element temp = V0.mul(pairing.pairing(H3phi, sigma.getY())).getImmutable();
        A1 = A1.div(temp).getImmutable();
        Boolean res4 = A1.isEqual(mpk.getE_gh_alpha());
        if (!res4) {
            System.out.println("CES verify error 1");
        }
//        else {
//            System.out.println("PES verify success");
//        }
        return res4;
    }


    public String trace(PESPublicKey mpk, Element[] tk, Map<Element, String> st, PESSignature sigma) {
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
        // Pairing pairing = PairingFactory.getPairing("params/MNT224.properties");
        Pairing pairing = PairingFactory.getPairing("params/SS512.properties");
//        Element r = pairing.getZr().newRandomElement().getImmutable();
//        Element s = r.negate().getImmutable();
//        Element s2 = r.invert().getImmutable();
//Boolean RES = s.isEqual(s2);


        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();

        String[] U = new String[]{"1", "2", "3", "4"};
        String[] S = new String[]{"1", "2", "3"};
        String signPolicy = "1 and 2 and 3";
        String encryptPolicy = "1 and 2 and 3";

        CES pes = new CES();
        PESPublicKey mpk = pes.setup(pairing, U, g, h);
        Element[] msk = pes.msk;
        PESAttributeKey aks = pes.keygen(mpk, msk, S, "id1");

        Element m = pairing.getGT().newRandomElement().getImmutable();
        try {
            PESCiphertext ct = pes.enc(mpk, m, encryptPolicy);
            Element decM = pes.dec(mpk, ct, aks);
            String sm = "hello world";
            PESSignature sigma = pes.sign(mpk, sm, signPolicy, aks);
            Boolean res = pes.verify(mpk, signPolicy, sigma);
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

}
