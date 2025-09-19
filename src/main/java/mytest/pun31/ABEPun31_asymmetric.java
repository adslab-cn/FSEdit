package mytest.pun31;

import basic.access.AccessControlEngine;
import basic.access.AccessControlParameter;
import basic.access.UnsatisfiedAccessControlException;
import basic.access.lsss.LSSSPolicyParameter;
import basic.access.lsss.lw10.LSSSLW10Engine;
import basic.access.parser.ParserUtils;
import basic.access.parser.PolicySyntaxException;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;

import java.util.*;

//it's  suitable for asymetric
public class ABEPun31_asymmetric {
    AccessControlEngine accessControlEngine = LSSSLW10Engine.getInstance();
    AccessControlParameter accessControlParameter;
    List<Element> msk;
    Integer n;
    Integer k;
    //debug
    Element s;

    public AccessControlEngine getAccessControlEngine() {
        return accessControlEngine;
    }

    public void setAccessControlEngine(AccessControlEngine accessControlEngine) {
        this.accessControlEngine = accessControlEngine;
    }

    public AccessControlParameter getAccessControlParameter() {
        return accessControlParameter;
    }

    public void setAccessControlParameter(AccessControlParameter accessControlParameter) {
        this.accessControlParameter = accessControlParameter;
    }

    public List<Element> getMsk() {
        return msk;
    }

    public void setMsk(List<Element> msk) {
        this.msk = msk;
    }

    public Integer getN() {
        return n;
    }

    public void setN(Integer n) {
        this.n = n;
    }

    public Integer getK() {
        return k;
    }

    public void setK(Integer k) {
        this.k = k;
    }

    public Element getS() {
        return s;
    }

    public void setS(Element s) {
        this.s = s;
    }

    public Pun31MasterPublicKey setup(Pairing pairing, int attrNum) {
        Element g = pairing.getG1().newRandomElement().getImmutable();

        Element gp = pairing.getG2().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        Element u = pairing.getG2().newRandomElement().getImmutable();
        Element v = pairing.getG2().newRandomElement().getImmutable();
        Element w = pairing.getG2().newRandomElement().getImmutable();
        Element alpha1 = pairing.getZr().newRandomElement().getImmutable();
        Element alpha2 = pairing.getZr().newRandomElement().getImmutable();
        Element beta = pairing.getZr().newRandomElement().getImmutable();
        Element alpha = alpha1.add(alpha2).getImmutable();
        Element eggAlpha = pairing.pairing(g, gp).powZn(alpha).getImmutable();
        Element gBeta = gp.powZn(beta).getImmutable();
        int LK[] = getLK(attrNum);
        this.n = LK[0];
        this.k = LK[1];
//        System.out.println("n: "+n+" k: "+k);
        BloomFilter bloomFilter = BloomFilter.getInstance(LK[0], LK[1]);
        Pun31MasterPublicKey mpk = new Pun31MasterPublicKey(g,gp, h, u, v, w, eggAlpha, gBeta, bloomFilter);
        msk = new ArrayList<>();
        msk.add(alpha1);
        msk.add(alpha2);
        return mpk;
    }

    public Pun31MasterPublicKey setup(Pairing pairing, int n,int k) {
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element gp = pairing.getG2().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        Element u = pairing.getG2().newRandomElement().getImmutable();
        Element v = pairing.getG2().newRandomElement().getImmutable();
        Element w = pairing.getG2().newRandomElement().getImmutable();
        Element alpha1 = pairing.getZr().newRandomElement().getImmutable();
        Element alpha2 = pairing.getZr().newRandomElement().getImmutable();
        Element beta = pairing.getZr().newRandomElement().getImmutable();
        Element alpha = alpha1.add(alpha2).getImmutable();
        Element eggAlpha = pairing.pairing(g, gp).powZn(alpha).getImmutable();
        Element gBeta = gp.powZn(beta).getImmutable();
        this.n = n;
        this.k = k;
//        System.out.println("n: "+n+" k: "+k);
        BloomFilter bloomFilter = BloomFilter.getInstance(n, k);
        Pun31MasterPublicKey mpk = new Pun31MasterPublicKey(g, h, u, v, w, eggAlpha, gBeta, bloomFilter);
        msk = new ArrayList<>();
        msk.add(alpha1);
        msk.add(alpha2);
        return mpk;
    }

    public Pun31UserPrivateKey keyGen(Pairing pairing, Pun31MasterPublicKey mpk, List<Element> msk, String[] userAttr) {
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element D0 = mpk.getGp().powZn(msk.get(0)).mul(mpk.getW().powZn(r)).getImmutable();
        Element D1 = mpk.getG().powZn(r).getImmutable();
        Map<String, Element> Ds2 = new HashMap<>();
        Map<String, Element> Ds3 = new HashMap<>();
        for (int i = 0; i < userAttr.length; i++) {
            Element ri = pairing.getZr().newRandomElement().getImmutable();
            Ds2.put(userAttr[i], mpk.getG().powZn(ri).getImmutable());
            Element ai = pairing.getZr().newElementFromBytes(userAttr[i].getBytes()).getImmutable();
            Element Di3 = (mpk.getU().powZn(ai).mul(mpk.getGp())).powZn(ri).mul(mpk.getV().powZn(r.negate())).getImmutable();
            Ds3.put(userAttr[i], Di3);
        }
        Element z = pairing.getZr().newRandomElement().getImmutable();
        Element K0 = mpk.getGp().powZn(msk.get(1)).mul(mpk.getGBeta().powZn(z)).getImmutable();
        Element K1 = mpk.getG().powZn(z).getImmutable();
        List<Element> Kn2 = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            Element Ki2 = pairing.getG2().newElementFromBytes(String.valueOf(i).getBytes()).powZn(z).getImmutable();
            Kn2.add(Ki2);
        }
        BitSet T = new BitSet(this.n);
        Pun31PunctureKey punctureKey = new Pun31PunctureKey(K0, K1, Kn2, T);
        Pun31UserPrivateKey sk = new Pun31UserPrivateKey();
        sk.setD0(D0);
        sk.setD1(D1);
        sk.setDs2(Ds2);
        sk.setDs3(Ds3);
        sk.setSk1(punctureKey);
        sk.setUserAttrs(userAttr);
        return sk;
    }

    public Pun31CipherText encrypt(Pairing pairing, Pun31MasterPublicKey mpk, String accessPolicy, Element messageGT) throws PolicySyntaxException {
        int[][] accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(accessPolicy);
        String[] attrs = ParserUtils.GenerateRhos(accessPolicy);//���Ա�ɷ�������Ҷ�ӽڵ������.������accessPolicy�а���������
        accessControlParameter = accessControlEngine.generateAccessControl(accessPolicyIntArrays, attrs);
        LSSSPolicyParameter lsss = (LSSSPolicyParameter) accessControlParameter;
        String[] rhos = lsss.getRhos();//�����±�i��ʾLSSS���У������±�[i]��Ӧ��ֵ��ʾLSSS�е�i�ж�Ӧ������
        Element s = pairing.getZr().newRandomElement().getImmutable();
        this.s = s;
        Map<String, Element> lambdas = accessControlEngine.secretSharing(pairing, s, accessControlParameter);
        Element C0 = mpk.getG().powZn(s).getImmutable();
//        Map<String, Element> Cs1 = new HashMap<>();
//        Map<String, Element> Cs2 = new HashMap<>();
//        Map<String, Element> Cs3 = new HashMap<>();
        List<Element> Cs1 = new ArrayList<>();
        List<Element> Cs2 = new ArrayList<>();
        List<Element> Cs3 = new ArrayList<>();

        for (String attr : lambdas.keySet()) {
            Element sitai = pairing.getZr().newRandomElement().getImmutable();
            Cs1.add(mpk.getW().powZn(lambdas.get(attr)).mul(mpk.getV().powZn(sitai)).getImmutable());
//            Cs1.put(attr, mpk.getW().powZn(lambdas.get(attr)).mul(mpk.getV().powZn(sitai)).getImmutable());
            Element pi = pairing.getZr().newElementFromBytes(attr.getBytes()).getImmutable();
//            Cs2.put(attr, (mpk.getU().powZn(pi).mul(mpk.getH())).powZn(sitai.negate()).getImmutable());
//            Cs3.put(attr, mpk.getG().powZn(sitai).getImmutable());
            Cs2.add((mpk.getU().powZn(pi).mul(mpk.getGp())).powZn(sitai.negate()).getImmutable());
            Cs3.add(mpk.getG().powZn(sitai).getImmutable());
        }
        String t = new String(C0.toBytes());
        List<Integer> ij = mpk.getBloomFilter().getIndex(t);
//        System.out.println("encrypt hash index: "+ij);
        List<Element> Lk1 = new ArrayList<>();
        List<Element> Lk2 = new ArrayList<>();
        for (int j = 0; j < k; j++) {
            Element faj = pairing.getZr().newRandomElement().getImmutable();
            Element Hij = pairing.getG2().newElementFromBytes(ij.get(j).toString().getBytes()).getImmutable();
            Element Lj1 = mpk.getGBeta().powZn(s).mul(Hij.powZn(faj.negate()).getImmutable());
            Lk1.add(Lj1);
            Lk2.add(mpk.getG().powZn(faj).getImmutable());
        }
        Element C = messageGT.mul(mpk.getEggAlpha().powZn(s)).getImmutable();
        Pun31CipherText cipherText = new Pun31CipherText();
        cipherText.setC(C);
        cipherText.setC0(C0);
        cipherText.setCs1(Cs1);
        cipherText.setCs2(Cs2);
        cipherText.setCs3(Cs3);
        cipherText.setLk1(Lk1);
        cipherText.setLk2(Lk2);
        return cipherText;
    }

    public Pun31UserPrivateKey puncture(Pairing pairing, Pun31MasterPublicKey mpk, Pun31UserPrivateKey sk, Pun31CipherText cipherText) {
        Pun31UserPrivateKey res = sk;
        Pun31PunctureKey PK = res.getSk1();
        String t = new String(cipherText.getC0().toBytes());
        BitSet T = PK.getT();
        List<Integer> index = mpk.getBloomFilter().update(T, t);
//        System.out.println("puncture hash index: "+index);
        List<Element> Kn2p = PK.getKn2();
        for (int i = 0; i < index.size(); i++) {
            Kn2p.set(index.get(i), null);
        }
        PK.setKn2(Kn2p);
        res.setSk1(PK);
        return res;
    }

    public Element decrypt(Pairing pairing, Pun31MasterPublicKey mpk, Pun31UserPrivateKey sk, Pun31CipherText cipherText, Element message) {
        Element B0 = null;
        try {
            //ABE����
            Map<String, Element> omegaElementsMap = accessControlEngine.reconstructOmegas(pairing, sk.getUserAttrs(), accessControlParameter);
            Element V0 = pairing.getGT().newOneElement().getImmutable();
            Element Ji;
            int i = 0;
            for (String attr : omegaElementsMap.keySet()) {
//                Element egg_Ci1_D1 = pairing.pairing(cipherText.getCs1().get(attr), sk.getD1()).getImmutable();
//                Element egg_Ci2_Dj2 = pairing.pairing(cipherText.getCs2().get(attr), sk.getDs2().get(attr)).getImmutable();
//                Element egg_Ci3_Dj3 = pairing.pairing(cipherText.getCs3().get(attr), sk.getDs3().get(attr)).getImmutable();
                Element egg_Ci1_D1 = pairing.pairing(sk.getD1(),cipherText.getCs1().get(i)).getImmutable();
                Element egg_Ci2_Dj2 = pairing.pairing(sk.getDs2().get(attr),cipherText.getCs2().get(i)).getImmutable();
                Element egg_Ci3_Dj3 = pairing.pairing(cipherText.getCs3().get(i), sk.getDs3().get(attr)).getImmutable();
                Ji = (egg_Ci1_D1.mul(egg_Ci2_Dj2).mul(egg_Ci3_Dj3)).powZn(omegaElementsMap.get(attr)).getImmutable();
                V0 = V0.mul(Ji).getImmutable();
                i++;
            }
            B0 = pairing.pairing(cipherText.getC0(), sk.getD0()).div(V0).getImmutable();
            //���Խ�����ȷ��
//            if(B0.isEqual( pairing.pairing(mpk.getG(),mpk.getG()).powZn(s.mul(msk.get(0)))) ){
//                System.out.println("abe decrypt ok");
//            }else{
//                System.out.println("abe decrypt no");
//            }
        } catch (UnsatisfiedAccessControlException e) {
            System.out.println("Attributes associated with the ciphertext do not satisfy access policy associated with the secret key.");
        }
        if (B0 == null) {
            System.out.println("abe decrypt fail");
            return null;
        }
        //���̽���
        Pun31PunctureKey punctureKey = sk.getSk1();
        List<Integer> index = mpk.getBloomFilter().check(punctureKey.getT(), new String(cipherText.getC0().toBytes()));//�����ж���Ϣ�Ƿ񱻾���
//            System.out.println("decrypt hash index: "+index);
        if (index.size() <= 0) {
            System.out.println("the cipherText has been punctured, so it cannot be decrypted");
            return null;
        }
        int smallesti = 0;
        Integer ix = index.get(0);
        for (int i = 1; i < index.size(); i++) {
            if (index.get(i) < ix) {
                ix = index.get(i);
                smallesti = i;
            }
        }
        Element egg_Lx1_K1 = pairing.pairing(punctureKey.getK1(),cipherText.getLk1().get(smallesti)).getImmutable();
        Element tmpKn2 = punctureKey.getKn2().get(ix);
        if (tmpKn2 == null) {
            System.out.println("no punctured key, so it cannot be decrypted");
            return null;
        }
        Element egg_Lx2_Kix2 = pairing.pairing(cipherText.getLk2().get(smallesti),punctureKey.getKn2().get(ix)).getImmutable();
        Element V1 = egg_Lx1_K1.mul(egg_Lx2_Kix2).getImmutable();
        Element B1 = pairing.pairing(cipherText.getC0(), punctureKey.getK0()).div(V1).getImmutable();
        //���Խ�����ȷ��
//        if(B1.isEqual( pairing.pairing(mpk.getG(),mpk.getG()).powZn(s.mul(msk.get(1)))) ){
//            System.out.println("pun decrypt ok");
//        }else{
//            System.out.println("pun decrypt no");
//        }
        Element sessionKey = B0.mul(B1);
        Element reMessage = cipherText.getC().div(sessionKey);
        if (reMessage.isEqual(message)) {
            System.err.println("decrypt yes:");
        } else {
            System.err.println("decrypt no:");
        }
        return reMessage;
    }
    public Element decrypt(Pairing pairing, Pun31MasterPublicKey mpk, Pun31UserPrivateKey sk, Pun31CipherText cipherText) {
        Element B0 = null;
        try {
            //ABE����
            Map<String, Element> omegaElementsMap = accessControlEngine.reconstructOmegas(pairing, sk.getUserAttrs(), accessControlParameter);
            Element V0 = pairing.getGT().newOneElement().getImmutable();
            Element Ji;
            int i = 0;
            for (String attr : omegaElementsMap.keySet()) {
//                Element egg_Ci1_D1 = pairing.pairing(cipherText.getCs1().get(attr), sk.getD1()).getImmutable();
//                Element egg_Ci2_Dj2 = pairing.pairing(cipherText.getCs2().get(attr), sk.getDs2().get(attr)).getImmutable();
//                Element egg_Ci3_Dj3 = pairing.pairing(cipherText.getCs3().get(attr), sk.getDs3().get(attr)).getImmutable();
                Element egg_Ci1_D1 = pairing.pairing(sk.getD1(),cipherText.getCs1().get(i) ).getImmutable();
                Element egg_Ci2_Dj2 = pairing.pairing(sk.getDs2().get(attr),cipherText.getCs2().get(i)).getImmutable();
                Element egg_Ci3_Dj3 = pairing.pairing(cipherText.getCs3().get(i), sk.getDs3().get(attr)).getImmutable();
                Ji = (egg_Ci1_D1.mul(egg_Ci2_Dj2).mul(egg_Ci3_Dj3)).powZn(omegaElementsMap.get(attr)).getImmutable();
                V0 = V0.mul(Ji).getImmutable();
                i++;
            }
            B0 = pairing.pairing(cipherText.getC0(), sk.getD0()).div(V0).getImmutable();

        } catch (UnsatisfiedAccessControlException e) {
            System.out.println("Attributes associated with the ciphertext do not satisfy access policy associated with the secret key.");
        }
        if (B0 == null) {
            System.out.println("abe decrypt fail");
            return null;
        }
        //���̽���
        Pun31PunctureKey punctureKey = sk.getSk1();
        List<Integer> index = mpk.getBloomFilter().check(punctureKey.getT(), new String(cipherText.getC0().toBytes()));//�����ж���Ϣ�Ƿ񱻾���
        if (index.size() <= 0) {
            System.out.println("the cipherText has been punctured, so it cannot be decrypted");
            return null;
        }
        int smallesti = 0;
        Integer ix = index.get(0);
        for (int i = 1; i < index.size(); i++) {
            if (index.get(i) < ix) {
                ix = index.get(i);
                smallesti = i;
            }
        }
        Element egg_Lx1_K1 = pairing.pairing(punctureKey.getK1(),cipherText.getLk1().get(smallesti)).getImmutable();
        Element tmpKn2 = punctureKey.getKn2().get(ix);
        if (tmpKn2 == null) {
            System.out.println("no punctured key, so it cannot be decrypted");
            return null;
        }
        Element egg_Lx2_Kix2 = pairing.pairing(cipherText.getLk2().get(smallesti),punctureKey.getKn2().get(ix)).getImmutable();
        Element V1 = egg_Lx1_K1.mul(egg_Lx2_Kix2).getImmutable().getImmutable();
        Element B1 = pairing.pairing(cipherText.getC0(), punctureKey.getK0()).div(V1).getImmutable();
        //���Խ�����ȷ��
        if(B1.isEqual( pairing.pairing(mpk.getG(),mpk.getGp()).powZn(s.mul(msk.get(1)))) ){
            System.out.println("pun decrypt ok");
        }else{
            System.out.println("pun decrypt no");
        }
        Element sessionKey = B0.mul(B1);
        Element reMessage = cipherText.getC().div(sessionKey).getImmutable();
        return reMessage;
    }

    public int[] getLK(int attrNum) {
        double pr = 0.001;
        int n = attrNum;
        double L = -1 * (n * Math.log(pr)) / Math.pow(Math.log(2), 2);
        double K = Math.ceil((L * Math.log(2) / n));
        int[] res = new int[2];
        res[0] = (int) Math.round(L);
        res[1] = (int) K;
        return res;
    }
}
