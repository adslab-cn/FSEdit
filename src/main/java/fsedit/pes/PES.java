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
import mytest.pun31.BloomFilter;
import mytest.pun31.SimpleHash;

import java.util.*;

public class PES {
    AccessControlEngine accessControlEngine = LSSSLW10Engine.getInstance();
    AccessControlParameter encrypt_accessControlParameter;
    AccessControlParameter sign_accessControlParameter;
    Element[] msk;
    BloomFilter bloomFilter;

    public Element[] getMsk() {
        return msk;
    }

    public PESPublicKey setup(Pairing pairing, String[] U, Element g, Element h, int[] param) {
        Element alpha = pairing.getZr().newRandomElement().getImmutable();
        Element a = pairing.getZr().newRandomElement().getImmutable();
        Element b = pairing.getZr().newRandomElement().getImmutable();
        Map<String, Element> vx = new HashMap<>();
        for (String x : U) {
            vx.put(x, pairing.getG1().newRandomElement().getImmutable());
        }
        Element[] ui = new Element[param[0]];
        for (int i = 0; i < param[0]; i++) {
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
        bloomFilter = BloomFilter.getInstance(param[0], param[1]);//n,k
        PESPublicKey mpk = new PESPublicKey(pairing, g, h, e_gh_alpha, ga, gb, vx, ui, g1, g2, f, bloomFilter.getFunc(),null,null,null,null);
        Element[] msk = new Element[]{g.powZn(alpha).getImmutable()};
        this.msk = msk;
        return mpk;
    }
    Element t111;
    public PESAttributeKey keygen(PESPublicKey mpk, Element[] msk, String[] S) {
        Pairing pairing = mpk.getPairing();
        Element t = pairing.getZr().newRandomElement().getImmutable();
//        t111=t;
        Element D = msk[0].mul((mpk.getGa().mul(mpk.getGb())).powZn(t)).getImmutable();
        Element D0 = mpk.getH().powZn(t).getImmutable();
        Element K0 = mpk.getG().powZn(t).getImmutable();
        Map<String, Element> Dx = new HashMap<>();
        for (String x : S) {
            Dx.put(x, mpk.getVx().get(x).powZn(t).getImmutable());
        }
        Element[] Ki = new Element[mpk.getUi().length];
        for (int i = 0; i < Ki.length; i++) {
            Ki[i] = mpk.getUi()[i].powZn(t).getImmutable();
        }
        BitSet B = new BitSet(bloomFilter.getDEFAULT_SIZE());
        PESAttributeKey aks = new PESAttributeKey(S, D, D0,null, K0, Dx, Ki, B);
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
        } else {
            System.out.println("PES decrypt success");
        }
        return decM;
    }
    public PESSignature sign(PESPublicKey mpk, String m, String signPolicy, PESAttributeKey aks) throws PolicySyntaxException, UnsatisfiedAccessControlException {
        Pairing pairing = mpk.getPairing();
        Boolean re = aks.getB().isEmpty();
        List<Integer> res;
        if (re) {
            res = new ArrayList<>();
            SimpleHash[] Hf = mpk.getHf();
            for (int i = 0; i < Hf.length; i++) {
                int x = Hf[i].hash(m);
                res.add(x);
            }
        } else {
            List<Integer> r1 = bloomFilter.check(aks.getB(), m);
            res = new ArrayList<>(r1);
            if (res.size() == 0) {
                System.out.println("======the message has been punctured======");
                return null;
            }
        }
        int epsilon = res.get(0);
        for (int i = 1; i < res.size(); i++) {
            if (res.get(i) < epsilon) {
                epsilon = res.get(i);
            }
        }
        JSONObject H1Msg = new JSONObject();
        H1Msg.put("m", m);
        H1Msg.put("policy", signPolicy);
        H1Msg.put("epsilon", epsilon);
        String H1Msg1 = H1Msg.toString();
        int[] phi = H1(H1Msg1.getBytes());
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element tp = pairing.getZr().newRandomElement().getImmutable();
//        tp111=tp;
        Element X = mpk.getH().powZn(r).getImmutable();
        Element Y = mpk.getG().powZn(r).getImmutable();
        Element Dp = aks.getD().mul((mpk.getGa().mul(mpk.getGb())).powZn(tp)).getImmutable();
        Element H3phi = H3(mpk, phi).getImmutable();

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
        PESSignature sigma = new PESSignature(m, epsilon, X, Y, Z, X0, Y0, Z0, Xi, Yi, Zi,null);
        sigma.setAccessControlParameter(accessControlParameter);
        return sigma;
    }

    public PESAttributeKey puncture(PESPublicKey mpk, String m, PESAttributeKey aks) {
        PESAttributeKey res = aks;
        List<Integer> index = bloomFilter.update(res.getB(), m);
        Element[] Ki = res.getKi();
        for (int i = 0; i < index.size(); i++) {
            Ki[index.get(i)] = null;
        }
        res.setKi(Ki);
        return res;
    }

    public Boolean verify(PESPublicKey mpk, String signPolicy, PESSignature sigma) throws PolicySyntaxException {
        Pairing pairing = mpk.getPairing();
        SimpleHash[] Hf = mpk.getHf();
        Boolean res0 = false;
        for (int i = 0; i < Hf.length; i++) {
            int x = Hf[i].hash(sigma.getM());
            if (x == sigma.getElpson()) {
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
        for (String x : sigma.getXi().keySet()) {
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
//        Boolean ttt  =V0.isEqual(pairing.pairing(mpk.getGb(),mpk.getH()).powZn(t111.add(tp111)));
        JSONObject H1Msg = new JSONObject();
        H1Msg.put("m", sigma.getM());
        H1Msg.put("policy", signPolicy);
        H1Msg.put("epsilon", sigma.getElpson());
        String H1Msg1 = H1Msg.toString();
        int[] phi = H1(H1Msg1.getBytes());
        Element H3phi = H3(mpk, phi).getImmutable();

        Element A1 = pairing.pairing(sigma.getZ(), mpk.getH()).getImmutable();
        Element temp = Ve.mul(V0).mul(pairing.pairing(H3phi, sigma.getX())).getImmutable();
        A1 = A1.div(temp).getImmutable();
        Boolean res4 = A1.isEqual(mpk.getE_gh_alpha());
        if (!res4) {
            System.out.println("PES verify error 4");
        }else {
            System.out.println("PES verify success");
        }
        return res4;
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
        int n = 50;
        int k = 10;
        int[] param = new int[]{n, k};

        String[] U = new String[]{"1", "2", "3", "4"};
        String[] S = new String[]{"1", "2", "3"};
        String signPolicy = "1 and 2 and 3";
        String encryptPolicy = "1 and 2 and 3";

        PES pes = new PES();
        PESPublicKey mpk = pes.setup(pairing, U, g, h, param);
        Element[] msk = pes.msk;
        PESAttributeKey aks = pes.keygen(mpk, msk, S);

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
