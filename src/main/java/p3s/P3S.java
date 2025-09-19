package p3s;

import basic.PairingUtils;
import basic.SerializeUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import p3s.CSEnc.CSEncryption;
import p3s.CSEnc.CipherText_CS;
import p3s.CSEnc.KeyPair_CS;
import p3s.CSEnc.PublicKey_CS;
import p3s.nizk.P3SProof;
import p3s.parameters.*;
import p3s.pch.PCHHasher;
import p3s.pch.chet.ch_rsa.Parameters.PublicKey_CH_RSA;
import p3s.pch.chet.parameters.HashResult_CHET;
import p3s.pch.parameters.HashResult_PCH;
import p3s.pch.parameters.KeyPair_PCH;
import p3s.pch.parameters.SecretKey_CHET_FAME;
import p3s.sps.KeyPair_SPS;
import p3s.sps.PublicKey_SPS;
import p3s.sps.SPS;
import p3s.sps.SPSSignature;

import java.math.BigInteger;
import java.util.*;

public class P3S {
    Params params;
    PCHHasher pchHasher;
    SPS sps;
    CSEncryption csEncryption;
    Integer m;
    Integer n;

    public P3S(Params params) {
        this.params = params;
        m = params.m;
        n = params.n;
        pchHasher = new PCHHasher();
        sps = new SPS();
        csEncryption = new CSEncryption();
//        nizk = new NIZK();
    }

    public void parGen() {
        pchHasher.genPublicParameter(params);
//        nizk.ppGen();
        sps.ppGen(params, m, n);
        csEncryption.ppGen(params);
    }

    public KeyPair_P3S setup() {
        KeyPair_PCH keyPair_pch = pchHasher.genMasterKey();
        KeyPair_SPS keyPair_SPS = sps.keyGen();
        PublicKey_P3S publicKey_p3S = new PublicKey_P3S(keyPair_pch.getPk_PCH(), keyPair_SPS.getPk_sign());
        SecretKey_P3S secretKey_p3S = new SecretKey_P3S(keyPair_pch.getSk_PCH(), keyPair_SPS.getSk_sign());
        KeyPair_P3S keyPair_p3S = new KeyPair_P3S(publicKey_p3S, secretKey_p3S);
        return keyPair_p3S;
    }

    public KeyPair_P3S_Sig keyGenSig() {
        KeyPair_CS keyPair_cs = csEncryption.kGen();
        KeyPair_SPS keyPair_SPS_ = sps.keyGen();
        Element x1 = OWF.drawX(params);
        Element y1 = OWF.getY(params, x1);
        PublicKey_P3S_Sig publicKey_p3S_sig = new PublicKey_P3S_Sig(y1, keyPair_SPS_.getPk_sign(), keyPair_cs.getCsPublicKey());
        SecretKey_P3S_Sig secretKey_p3S_sig = new SecretKey_P3S_Sig(x1, keyPair_SPS_.getSk_sign(), keyPair_cs.getCsSecretKey());
        return new KeyPair_P3S_Sig(publicKey_p3S_sig, secretKey_p3S_sig);
    }

    public Element[] keyGenSan() {
        Element x2 = OWF.drawX(params);
        Element y2 = OWF.getY(params, x2);
        return new Element[]{x2, y2};
    }

    public Signature_P3S sign(PublicKey_P3S pk_p3s, KeyPair_P3S_Sig signerKey,
                              List<byte[]> message, byte[] msg, List<Integer> A, String policy, Map<String, Long> detailTime) {
        long begin = System.currentTimeMillis();
        HashResult_PCH hashResult_pch = pchHasher.computeHash(pk_p3s.getPk_pch(), msg, policy);
        long end = System.currentTimeMillis();
        detailTime.put("pchTime", (end - begin));
        //creat msg_unchangeable
        begin = System.currentTimeMillis();
        Map<Integer, byte[]> msg_unchangeable = new HashMap<>();
        for (int i = 0; i < message.size(); i++) {
            if (!A.contains(Integer.valueOf(i))) {
                msg_unchangeable.put(Integer.valueOf(i), message.get(i));
            }
        }
        //msg for sign (pk_p3s,pk_p3s_sig,m!A,h,A)
        Element[] msgSPS = getInputForSign(pk_p3s, signerKey.getPk_p3S_sig(), A, msg_unchangeable, hashResult_pch, policy);
        SPSSignature sigma_m = sps.sign(signerKey.getSk_p3s_sig().getSecretKey_SPS_(), msgSPS);
        end = System.currentTimeMillis();
        detailTime.put("spsTime", (end - begin));
        //cs
        begin = System.currentTimeMillis();
        CipherText_CS c = csEncryption.enc(signerKey.getPk_p3S_sig().getPublicKey_cs(), signerKey.getPk_p3S_sig().getY1());
        end = System.currentTimeMillis();
        detailTime.put("csTime", (end - begin));
        //nizk proof
        begin = System.currentTimeMillis();
        Map<String, Element> pi_1=generateProof_1(signerKey.getPk_p3S_sig(), c,signerKey.getSk_p3s_sig().getX1(),null);
        Map<String, Element> pi_3=generateProof_2(signerKey.getPk_p3S_sig(),sigma_m);
        P3SProof pi =new P3SProof(pi_1,pi_3);
        end = System.currentTimeMillis();
        detailTime.put("nizkTime", (end - begin));
        //puli
        Signature_P3S signature_p3S = new Signature_P3S(hashResult_pch, A, sigma_m, policy, c, pi);
        signature_p3S.setMsg(msg);
        signature_p3S.setMsgList(message);
        signature_p3S.setMsg_unchangeable(msg_unchangeable);
        return signature_p3S;
    }

    public Map<String, Element> generateProof_1( PublicKey_P3S_Sig signerPublicKey, CipherText_CS c,Element signX,Element sanX) {
        Pairing pairing = params.curveParams;
        Element g = params.g;
        PublicKey_CS csPublicKey = signerPublicKey.getPublicKey_cs();
        PublicKey_SPS spsPublicKey = signerPublicKey.getPublicKey_SPS();
        Element a1 = pairing.getZr().newRandomElement().getImmutable();
        Element a2 = pairing.getZr().newRandomElement().getImmutable();
        Element u1 = csPublicKey.getG1().powZn(a1).getImmutable();
        Element u2 = csPublicKey.getG2().powZn(a1).getImmutable();
        Element e1 =csPublicKey.getH().powZn(a1).mul(g.powZn(a2)).getImmutable();
        Element v1 = (csPublicKey.getC().mul(csPublicKey.getD().powZn(c.getA()))).powZn(a1).getImmutable();

        byte[] obyte = mergeMultipleArrays(Arrays.asList(u1.toBytes(), u2.toBytes(), e1.toBytes(), v1.toBytes(), "label".getBytes()));
        Element o = PairingUtils.MapByteArrayToGroup(pairing, obyte, PairingUtils.PairingGroupType.Zr);
        Element r1 = a1.sub(o.mul(c.getR())).getImmutable();
        Element r2 = a2.sub(o.mul(c.getR())).getImmutable();
        Element r3=null;
        if(signX!=null){
            r3 = a2.sub(o.mul(signX)).getImmutable();//nizk for CS for signer
        }else  if(sanX!=null){
            r3 = a2.sub(o.mul(sanX)).getImmutable();
        }
        Map<String, Element> pi_1 = new HashMap<>();
        pi_1.put("o", o);
        pi_1.put("r1", r1);
        pi_1.put("r2", r2);
        pi_1.put("r3", r3);
        return pi_1;
    }

    public  Map<String, Element>  generateProof_2( PublicKey_P3S_Sig signerPublicKey, SPSSignature spsSignature) {
        //nizk for CS for signer
        Pairing pairing = params.curveParams;
        Element g = params.g;
        Element h = params.h;
        PublicKey_SPS spsPublicKey = signerPublicKey.getPublicKey_SPS();
        //nizk for SPS
        //(0)
        Element b1 = pairing.getZr().newRandomElement().getImmutable();
        Element b2 = pairing.getZr().newRandomElement().getImmutable();
        Element b3 = pairing.getZr().newRandomElement().getImmutable();
        Element X = spsSignature.getG_r().mul(g.powZn(b1)).getImmutable();//R
        Element Y = spsSignature.getH_s().mul(h.powZn(b2)).getImmutable();//S
        Element Z = spsSignature.getH_t()[0].mul(h.powZn(b2)).getImmutable();//T
        Element W = spsSignature.getMsg()[0].mul(h.powZn(b3)).getImmutable();//M
        //(1)
        Element c1 = pairing.getZr().newRandomElement().getImmutable();
        Element c2 = pairing.getZr().newRandomElement().getImmutable();
        Element c3 = pairing.getZr().newRandomElement().getImmutable();
        Element c4 = pairing.getZr().newRandomElement().getImmutable();
        Element E1 = pairing.pairing(g, Y).powZn(c1).mul(pairing.pairing(X, h).powZn(c2)).mul(pairing.pairing(g, h).powZn(c3.negate())).getImmutable();
        Element E2 = pairing.pairing(g, Z).powZn(c1).mul(pairing.pairing(X, h).powZn(c2)).mul(pairing.pairing(g, h).powZn((c3.add(c4)).negate()))
                .mul(pairing.pairing(spsPublicKey.getG_v(), h).powZn(c2.negate())).getImmutable();
        byte[] o2byte = mergeMultipleArrays(Arrays.asList(E1.toBytes(), E2.toBytes(), "label".getBytes()));
        Element o2 = PairingUtils.MapByteArrayToGroup(pairing, o2byte, PairingUtils.PairingGroupType.Zr);
        Element s1 = c1.sub(o2.mul(b1)).getImmutable();
        Element s2 = c2.sub(o2.mul(b2)).getImmutable();
        Element s3 = c3.sub(o2.mul(b1).mul(b2)).getImmutable();
        Element s4 = c4.sub(o2.mul(b3)).getImmutable();
        Map<String, Element> pi_3 = new HashMap<>();
        pi_3.put("X", X);
        pi_3.put("Y", Y);
        pi_3.put("Z", Z);
        pi_3.put("W", W);
        pi_3.put("o2", o2);
        pi_3.put("s1", s1);
        pi_3.put("s2", s2);
        pi_3.put("s3", s3);
        pi_3.put("s4", s4);

        Element P = pairing.pairing(g, sps.h_y[0]).mul(pairing.pairing(spsPublicKey.getG_v(), h)).getImmutable();
        Element Q = pairing.pairing(spsPublicKey.getG_v(), sps.h_y[0]).getImmutable();
        pi_3.put("P", P);
        pi_3.put("Q", Q);
        return pi_3;
    }

    public Boolean verifyProof(PublicKey_P3S_Sig signerPublicKey, CipherText_CS c, P3SProof pi) {
        Pairing pairing = params.curveParams;
        Element g = params.g;
        Element h = params.h;
        PublicKey_CS csPublicKey = signerPublicKey.getPublicKey_cs();
        PublicKey_SPS spsPublicKey = signerPublicKey.getPublicKey_SPS();
        //signer
        Map<String, Element> pi_1 = pi.getPi_1();
        Element u1_p = csPublicKey.getG1().powZn(pi_1.get("r1")).mul(c.getU1().powZn(pi_1.get("o"))).getImmutable();
        Element u2_p = csPublicKey.getG2().powZn(pi_1.get("r1")).mul(c.getU2().powZn(pi_1.get("o"))).getImmutable();
        Element e1_p = csPublicKey.getH().powZn(pi_1.get("r1")).mul(g.powZn(pi_1.get("r3"))).mul(c.getE().powZn(pi_1.get("o"))).getImmutable();
        Element v1_p = (csPublicKey.getC().mul(csPublicKey.getD().powZn(c.getA()))).powZn(pi_1.get("r1")).mul(c.getV().powZn(pi_1.get("o"))).getImmutable();

        byte[] obyte_p = mergeMultipleArrays(Arrays.asList(u1_p.toBytes(), u2_p.toBytes(), e1_p.toBytes(), v1_p.toBytes(), "label".getBytes()));
        Element o_p = PairingUtils.MapByteArrayToGroup(pairing, obyte_p, PairingUtils.PairingGroupType.Zr);
        boolean res1 = o_p.isEqual(pi_1.get("o"));
        if (!res1) {
            System.out.println("nizk verify fial 1");
        }
        //sanitizer
        Map<String, Element> pi_3 = pi.getPi_3();
        Element E1_p = pairing.pairing(g, pi_3.get("Y")).powZn(pi_3.get("s1"))
                .mul(pairing.pairing(pi_3.get("X"), h).powZn(pi_3.get("s2")))
                .mul(pairing.pairing(g, h).powZn(pi_3.get("s3").negate()))
                .mul(pairing.pairing(pi_3.get("X"), pi_3.get("Y")).powZn(pi_3.get("o2")))
                .mul(pi_3.get("P").powZn(pi_3.get("o2").negate())).getImmutable();
        Element E2_p = pairing.pairing(g, pi_3.get("Z")).powZn(pi_3.get("s1"))
                .mul(pairing.pairing(pi_3.get("X"), h).powZn(pi_3.get("s2")))
                .mul(pairing.pairing(g, h).powZn((pi_3.get("s3").add(pi_3.get("s4"))).negate()))
                .mul(pairing.pairing(spsPublicKey.getG_v(), h).powZn(pi_3.get("s2").negate()))
                .mul(pairing.pairing(pi_3.get("X"), pi_3.get("Z")).powZn(pi_3.get("o2")))
                .mul(pairing.pairing(g, pi_3.get("W")).powZn(pi_3.get("o2").negate()))
                .mul(pairing.pairing(spsPublicKey.getG_v(), pi_3.get("Y")).powZn(pi_3.get("o2").negate()))
                .mul(pi_3.get("Q").powZn(pi_3.get("o2").negate())).getImmutable();

        byte[] o2byte_p = mergeMultipleArrays(Arrays.asList(E1_p.toBytes(), E2_p.toBytes(), "label".getBytes()));
        Element o2_p = PairingUtils.MapByteArrayToGroup(pairing, o2byte_p, PairingUtils.PairingGroupType.Zr);
        boolean res3 = o2_p.isEqual(pi_3.get("o2"));
        if (!res3) {
            System.out.println("nizk verify fial 2");
        }
        return res1 && res3;
    }

    public SecretKey_S_P3S addSan(PublicKey_P3S pk_p3s, SecretKey_P3S sk_p3s, Element pk_p3s_san, String[] attributes) {
        SecretKey_CHET_FAME sk_p = pchHasher.genKey(sk_p3s.getSk_pch(), attributes);
        Element[] inputForSign_sks = getInputForSign_sks(pk_p3s_san, pk_p3s);
        SPSSignature spsSignature = sps.sign(sk_p3s.getSk_sign(), inputForSign_sks);
        return new SecretKey_S_P3S(spsSignature, sk_p);
    }

    public boolean verify(PublicKey_P3S pk, PublicKey_P3S_Sig pk_sig, Signature_P3S sigma, List<byte[]> message, byte[] msg, Map<String, Long> detailTime) {
        //check sigma_m sigma is valid
        long begin = System.currentTimeMillis();
        Element[] inputForSign = getInputForSign(pk, pk_sig, sigma.getA(), sigma.getMsg_unchangeable(), sigma.getHashResult_pch(), sigma.getPolicy());
        boolean checkSPS = sps.verify(pk_sig.getPublicKey_SPS(), inputForSign, sigma.getSigma_m());
        long end = System.currentTimeMillis();
        detailTime.put("spsVerifyTime", (end - begin));
        if (!checkSPS) {
            System.out.println("===================sps verify fail===================");
//            return false;
        }
        //check PI is valid
        begin = System.currentTimeMillis();
        boolean checkPi = verifyProof(pk_sig, sigma.getC(), sigma.getPi());
        end = System.currentTimeMillis();
        detailTime.put("nizkVerifyTime", (end - begin));
        if (!checkPi) {
            System.out.println("===================pi verify fail===================");
//            return false;
        }
        //check m!A is contained in m in correct sequence and right place
        boolean chekMadm = checkMes_unchangeable(sigma.getMsgList(), sigma.getMsg_unchangeable());
        if (!chekMadm) {
            System.out.println("===================m!A check fail===================");
//            return false;
        }
        begin = System.currentTimeMillis();
        boolean checkPCH = pchHasher.verify(pk.getPk_pch(), msg, sigma.getHashResult_pch());
        end = System.currentTimeMillis();
        detailTime.put("pchVerifyTime", (end - begin));
        if (!checkPCH) {
            System.out.println("===================pch verify fail===================");
//            return false;
        }
        return true;
    }

    public Signature_P3S sanitize(PublicKey_P3S pk_p3s, PublicKey_P3S_Sig pk_p3s_sig, Element[] keypair_p3s_san,
                                  SecretKey_S_P3S sk_S, List<byte[]> msgList, byte[] msg,
                                  Signature_P3S sigma, List<byte[]> msgListChg, byte[] msgChg, Map<String, Long> detailTime) {
        //check sigma_sks is valid
        long begin = System.currentTimeMillis();
        Element[] inputForSign_sks = getInputForSign_sks(keypair_p3s_san[1], pk_p3s);
        boolean verify_for_sign = sps.verify(pk_p3s.getPk_sign(), inputForSign_sks, sk_S.getSigma_sks());
        long end = System.currentTimeMillis();
        detailTime.put("spsChgVerifyTime", (end - begin));
        if (!verify_for_sign) {
            System.err.println("The signature for sk_s is not valid");
        }
        // check sigma is valid ,including hashResult,Pi,sigma_m,
        begin = System.currentTimeMillis();
        checkSignatureIsValid(pk_p3s, pk_p3s_sig, msg, sigma);
        HashResult_PCH hashResult_pch = sigma.getHashResult_pch();
        BigInteger h1 = hashResult_pch.getHashResult_chet().getH1();
        BigInteger h2 = hashResult_pch.getHashResult_chet().getH2();
        PublicKey_CH_RSA pk1 = hashResult_pch.getHashResult_chet().getPk1();
        PublicKey_CH_RSA pk2 = hashResult_pch.getHashResult_chet().getPk2();
        BigInteger[] r_p = pchHasher.adapt(pk_p3s.getPk_pch(), sk_S.getSk_Sp(), hashResult_pch, msg, msgChg);
        HashResult_PCH hashResult_pch_p = new HashResult_PCH(new HashResult_CHET(h1, h2, r_p[0], r_p[1], pk1, pk2), hashResult_pch.getCipherText_fame());
        end = System.currentTimeMillis();
        detailTime.put("pchChgTime", (end - begin));
        begin = System.currentTimeMillis();
        CipherText_CS cipherText_cs_p = csEncryption.enc(pk_p3s_sig.getPublicKey_cs(), keypair_p3s_san[1]);
        end = System.currentTimeMillis();
        detailTime.put("csChgTime", (end - begin));
        begin = System.currentTimeMillis();
        Map<String, Element> pi_1=generateProof_1(pk_p3s_sig, cipherText_cs_p,null,keypair_p3s_san[0]);
        P3SProof piChg =new P3SProof(pi_1,sigma.getPi().getPi_3());

        end = System.currentTimeMillis();
        detailTime.put("nizkChgTime", (end - begin));
        Signature_P3S signatureChg = new Signature_P3S(hashResult_pch_p, sigma.getA(), sigma.getSigma_m(), sigma.getPolicy(), cipherText_cs_p, piChg);//FIXME change PI
        signatureChg.setMsg(msgChg);
        signatureChg.setMsgList(msgListChg);
        signatureChg.setMsg_unchangeable(sigma.getMsg_unchangeable());
        return signatureChg;
    }

    public void proof(PublicKey_P3S pk_p3s, PublicKey_P3S_Sig pk_p3s_sig, SecretKey_P3S_Sig sk_p3s_sig, ArrayList<byte[]> message, byte[] msg, Signature_P3S sigma) {
        // check sigma is valid ,including hashResult,Pi,sigma_m,
        checkSignatureIsValid(pk_p3s, pk_p3s_sig, msg, sigma);
        //dec pk
        Element pk = csEncryption.dec(sk_p3s_sig.getSecretKey_cs(), sigma.getC());
        //get PI_p3s
    }

    public boolean judge(PublicKey_P3S pk_p3s, PublicKey_P3S_Sig pk_p3s_sig, ArrayList<byte[]> message, byte[] msg, Signature_P3S sigma) {
        // check sigma is valid ,including hashResult,Pi,sigma_m,
        boolean vs = checkSignatureIsValid(pk_p3s, pk_p3s_sig, msg, sigma);
        //check  PI_p3s is valid
        return vs;
    }

    private Element[] getInputForSign(PublicKey_P3S pk_p3s, PublicKey_P3S_Sig pk_p3s_sig, List<Integer> A, Map<Integer, byte[]> msg_unchangeable, HashResult_PCH h, String policy) {
        Element[] res = new Element[m];
        try {
            String s1 = SerializeUtils.serialize(pk_p3s);
            String s2 = SerializeUtils.serialize(pk_p3s_sig);
            String s3 = SerializeUtils.serialize(A);
            String s4 = SerializeUtils.serialize(msg_unchangeable);
            String s5 = SerializeUtils.serialize(h);
            String input = s1 + s2 + s3 + s4 + s5 + policy;
            res[0] = params.curveParams.getG2().newElementFromBytes(input.getBytes()).getImmutable();
        } catch (Exception e) {
            e.printStackTrace();
        }
        return res;
    }

    private Element[] getInputForSign_sks(Element pk_p3s_san, PublicKey_P3S pk_p3s) {
        Element[] msg = new Element[m];
        try {
            String s1 = new String(pk_p3s_san.toBytes());
            String s2 = SerializeUtils.serialize(pk_p3s);
            String s = s1 + s2;
            byte[] bytes = s.getBytes();
            Element e = params.curveParams.getG2().newElementFromBytes(bytes).getImmutable();
            msg[0] = e;
        } catch (Exception e) {
            e.printStackTrace();
        }
        return msg;
    }

    private boolean checkSignatureIsValid(PublicKey_P3S pk_p3s, PublicKey_P3S_Sig pk_p3s_sig, byte[] message, Signature_P3S sigma) {
        Element[] inputForSign = getInputForSign(pk_p3s, pk_p3s_sig, sigma.getA(), sigma.getMsg_unchangeable(), sigma.getHashResult_pch(), sigma.getPolicy());
        boolean verify_for_sigma_m = sps.verify(pk_p3s_sig.getPublicKey_SPS(), inputForSign, sigma.getSigma_m());
        boolean verify_for_hr = pchHasher.verify(pk_p3s.getPk_pch(), message, sigma.getHashResult_pch());
        if (!verify_for_sigma_m || !verify_for_hr) {
            System.err.println("The signature is not valid");
           return false;
        }//FIXME: PI have not checked
        return true;
    }

    //check m!A is contained in m in correct sequence and right place
    private boolean checkMes_unchangeable(List<byte[]> message, Map<Integer, byte[]> msg_unchangeable) {
        boolean result = true;
        for (Integer i : msg_unchangeable.keySet()) {
            if (message.contains(msg_unchangeable.get(i))) {
                int index = message.indexOf(msg_unchangeable.get(i));
                if (!i.equals(index)) {
                    result = false;
                }
            } else {
                result = false;
            }
        }
        return result;
    }

    public byte[] mergeMultipleArrays(List<byte[]> arrays) {
        int length = 0;
        for (int i = 0; i < arrays.size(); i++) {
            length += arrays.get(i).length;
        }
        int interimLength = 0;
        byte[] result = new byte[length];
        for (int i = 0; i < arrays.size(); i++) {
            System.arraycopy(arrays.get(i), 0, result, interimLength, arrays.get(i).length);
            interimLength += arrays.get(i).length;
        }
        return result;
    }
}
