package fceds.FCEDS;

public class temp {
//    private Pairing curveParams;
//    Integer L;//消息长度
//    public Field G, GT, Zr, H1, H2;
//    public TDSCPublicParam mpk;
//    public TDSCMasterSecretKey msk;
//    AUT aut;
//    EQS eqs;
//
//    public temp(Integer L) {
//        this.L = L;
//        mpk = new TDSCPublicParam();
//        curveParams = PairingFactory.getPairing("a.properties");
//        G = curveParams.getG1();
//        GT = curveParams.getGT();
//        H2 = curveParams.getG2();
//        Zr = curveParams.getZr();
//        H1 = G;
//        mpk.G = G;
//        mpk.GT = GT;
//        mpk.H2 = H2;
//        mpk.Zr = Zr;
//        mpk.g = G.newRandomElement().getImmutable();
//        mpk.w = G.newRandomElement().getImmutable();
//        mpk.h = H2.newRandomElement().getImmutable();
//        aut = new AUT();
//        aut.setup(curveParams, G, H2, GT, Zr);
//        eqs = new EQS();
//        eqs.bGGen(10, curveParams, G, H2, GT, Zr, mpk.h, mpk.g);
//    }
//
//    public TDSCMasterSecretKey setup(Integer L) {
//        msk = new TDSCMasterSecretKey();
//        msk.a1 = Zr.newRandomElement().getImmutable();
//        msk.a2 = Zr.newRandomElement().getImmutable();
//        msk.b1 = Zr.newRandomElement().getImmutable();
//        msk.b2 = Zr.newRandomElement().getImmutable();
//        Element d1 = Zr.newRandomElement().getImmutable();
//        Element d2 = Zr.newRandomElement().getImmutable();
//        Element d3 = Zr.newRandomElement().getImmutable();
//        msk.d4 = Zr.newRandomElement().getImmutable();
//        msk.gd1 = mpk.g.powZn(d1);
//        msk.gd2 = mpk.g.powZn(d2);
//        msk.gd3 = mpk.g.powZn(d3);
//        mpk.T1 = curveParams.pairing(mpk.g, mpk.h).powZn(d1.mul(msk.a1).add(d3)).getImmutable();
//        mpk.T2 = curveParams.pairing(mpk.g, mpk.h).powZn(d2.mul(msk.a2).add(d3)).getImmutable();
//        AUTPublicSecretKey autPublicSecretKey = aut.keyGen();
//        mpk.pk_aut = autPublicSecretKey.autPublicKey;
//        msk.sk_aut = autPublicSecretKey.autSecretKey;
//        this.L = L;
//        return msk;
//    }
//
//    public DWPublicSecretKey kGenDW(TDSCPublicParam mpk, TDSCMasterSecretKey msk, String[] Sdw, String aID) throws NoSuchAlgorithmException {
//        Element t = mpk.Zr.newRandomElement().getImmutable();//EQS私钥
//        ArrayList<Element> ti = new ArrayList<>();
//        Element T = mpk.h.duplicate().mulZn(t.duplicate()).getImmutable();//EQS公钥
//        ArrayList<Element> Ti = new ArrayList<>();
//        Element tempi;
//        for (int i = 0; i < L; i++) {
//            tempi = mpk.Zr.newRandomElement();
//            ti.add(tempi);
//            Ti.add(T.duplicate().mulZn(tempi));
//        }
//        Element KaID = mpk.G.newRandomElement().getImmutable();//自同构签名
//        AUTSignature σKdID = aut.sign(KaID, null);
//        Element ri;//TABS签名
//        Map<String, Element> ski0 = new HashMap<>();
//        Map<String, Element> ski1 = new HashMap<>();
//        for (int i = 0; i < Sdw.length; i++) {
//            Element tm = mpk.G.newElementFromBytes(Sdw[i].getBytes());
//            ri = mpk.Zr.newRandomElement();
//            ski0.put(Sdw[i], tm.duplicate().powZn(msk.d4).mul(KaID.duplicate().powZn(ri)));
//            ski1.put(Sdw[i], mpk.g.duplicate().powZn(ri));
//        }
//        DWPublicSecretKey dwPublicSecretKey = new DWPublicSecretKey(new EQSPublicKey(T, Ti), new EQSSecretKey(t, ti), new TABSSecretKey(KaID, σKdID, ski0, ski1, Sdw));
//        return dwPublicSecretKey;
//    }
//
//    public AUAttrSecretKey kGenAU(TDSCPublicParam mpk, TDSCMasterSecretKey msk, String[] Sau, String aID) throws NoSuchAlgorithmException {
//        Element KaID = mpk.G.newRandomElement().getImmutable();//自同构签名
//        AUTSignature σKdID = aut.sign(KaID, null);
//        Element ui;//TABS签名
//        Map<String, Element> ski0 = new HashMap<>();
//        Map<String, Element> ski1 = new HashMap<>();
//        for (int i = 0; i < Sau.length; i++) {
//            Element tm = mpk.G.newElementFromBytes(Sau[i].getBytes());
//            ui = mpk.Zr.newRandomElement();
//            ski0.put(Sau[i], tm.duplicate().powZn(msk.d4).mul(KaID.duplicate().powZn(ui)));
//            ski1.put(Sau[i], mpk.g.duplicate().powZn(ui));
//        }
//        //ABE
//        Element k1 = mpk.Zr.newRandomElement().getImmutable();
//        Element k2 = mpk.Zr.newRandomElement().getImmutable();
//        Element[] k = new Element[]{k1.mul(msk.b1), k2.mul(msk.b2), k1.add(k2)};
//        ArrayList<Element> sk0 = new ArrayList<>();
//        for (int i = 0; i < 3; i++) {
//            sk0.add(mpk.h.powZn(k[i]));
//        }
//        Map<String, ArrayList<Element>> sk_ati = new HashMap<>();
//        Element[] a = new Element[]{msk.a1, msk.a2};
//        for (int i = 0; i < Sau.length; i++) {
//            ArrayList<Element> skati = new ArrayList<>();
//            Element ri = mpk.Zr.newRandomElement();
//            for (int j = 1; j < 3; j++) {
//                Element tmp1 = H2.newOneElement();
//                for (int t = 1; t < 4; t++) {
//                    tmp1.mul(mpk.H2.newElementFromBytes((Sau[i] + String.valueOf(t) + String.valueOf(j)).getBytes()).powZn(k[t - 1].duplicate().div(a[j - 1])));
//                }
//                Element tm = mpk.g.duplicate().powZn(ri.duplicate().div(a[j - 1])).mul(tmp1);
//                skati.add(tm);
//            }
//            skati.add(mpk.g.duplicate().powZn(ri.duplicate().mul(-1)));
//        }
//        Element sigma = Zr.newRandomElement();
//        ArrayList<Element> sk_p = new ArrayList<>();
//        for (int i = 1; i < 3; i++) {
//            Element tmp1 = H2.newOneElement();
//            for (int t = 1; t < 4; t++) {
//                tmp1.mul(mpk.H2.newElementFromBytes(("01" + String.valueOf(t) + String.valueOf(i)).getBytes()).powZn(k[t - 1].duplicate().div(a[i - 1])));
//            }
//            Element tm = mpk.g.duplicate().powZn(sigma.duplicate().div(a[i - 1])).mul(tmp1).mulZn(sigma);
//            sk_p.add(tm);
//        }
//        sk_p.add(msk.gd3.duplicate().mul(mpk.g.powZn(sigma.duplicate().mul(-1))));
//        AUAttrSecretKey auAttrSecretKey = new AUAttrSecretKey(new TABSSecretKey(KaID, σKdID, ski0, ski1, Sau), new FAMESecretKey(sk0, sk_ati, sk_p));
//        return auAttrSecretKey;
//    }
//
//    public TDSCSignature sign(TDSCPublicParam tdscPublicParam, String message, String policy, DWPublicSecretKey dwPublicSecretKey, List<Integer> am) {
//        TDSCSignature tdscSignature = new TDSCSignature();
//        tdscSignature.Xi = new ArrayList<>();//EQS加密消息
//        tdscSignature.Yi = new ArrayList<>();
//        ArrayList<Element> yi = new ArrayList<>();
//        Element tempxi;
//        Element tempyi;
//        Element temp;
//        for (int i = 0; i < L; i++) {
//            tempxi = tdscPublicParam.Zr.newRandomElement();
//            tempyi = tdscPublicParam.Zr.newRandomElement();
//            yi.add(tempyi);
//            temp = tdscPublicParam.g.powZn(tempxi);
//            tdscSignature.Xi.add(temp);
//            tdscSignature.Yi.add(temp.duplicate().powZn(tempyi));
//        }
//        tdscSignature.u = eqs.sign(tdscSignature.Xi, dwPublicSecretKey.skDW);
//        tdscSignature.n = eqs.sign(tdscSignature.Yi, dwPublicSecretKey.skDW);
//
//        byte[] bytes = message.getBytes();
//        tdscSignature.σi = new ArrayList<>();
//        List<Element> ξi = new ArrayList<>();
//        for (int i = 0; i < L; i++) {
//            if (am.contains(i)) {
//                ξi.add(yi.get(i));
//            } else {
//                ξi.add(mpk.Zr.newZeroElement());
//            }
//            byte[] t1 = String.valueOf(i).getBytes();
//            byte[] t2 = new byte[t1.length + 1];
//            System.arraycopy(t1, 0, t2, 0, t1.length);
//            t2[t1.length] = bytes[i];
//            tdscSignature.σi.add(mpk.H2.newElementFromBytes(t2).powZn(yi.get(i)));//需要使用加密hash函数H
//        }
//
//        return tdscSignature;
//    }
//
//    public TDSCSignature signChg(TDSCPublicParam tdscPublicParam, DWPublicSecretKey dwPublicSecretKey,
//                                 String meaasge, String policy, TDSCSignature tdscSignature, List<Integer> dm,
//                                 AUAttrSecretKey auAttrSecretKey) throws Exception {
//        TDSCSignature tdscSignatureChg = tdscSignature;
//        Element r = tdscPublicParam.Zr.newRandomElement().getImmutable();//EQS修改
//        Element s = tdscPublicParam.Zr.newRandomElement().getImmutable();
//        Element rs = r.duplicate().mulZn(s);
//        tdscSignatureChg.u = eqs.chgRep(tdscSignatureChg.u, r, dwPublicSecretKey.pkDW);
//        tdscSignatureChg.n = eqs.chgRep(tdscSignatureChg.n, rs, dwPublicSecretKey.pkDW);
//
//
//        return tdscSignatureChg;
//    }
//
//    public void verify(TDSCPublicParam tdscPublicParam, DWPublicSecretKey dwPublicSecretKey,
//                       String policy, String meaasge, TDSCSignature tdscSignature) throws NoSuchAlgorithmException {
//        Boolean eqsRes1 = eqs.verify(tdscSignature.u, dwPublicSecretKey.pkDW);//EQS验证
//        Boolean eqsRes2 = eqs.verify(tdscSignature.n, dwPublicSecretKey.pkDW);
//        if (!eqsRes1) {
//            System.out.println("EQS签名1验证失败");
//
//        } else if (!eqsRes2) {
//            System.out.println("EQS签名2验证失败");
//
//        } else {
//            System.out.println("EQS签名验证ok");
//        }
//
//
//    }
//
//    private static void elementFromString(Element h, String s)
//            throws NoSuchAlgorithmException {
//        MessageDigest md = MessageDigest.getInstance("SHA-1");
//        byte[] digest = md.digest(s.getBytes());
//        h.setFromHash(digest, 0, digest.length);
//    }
}

