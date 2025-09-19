package mytest.pass;

import basic.EQS.EQS;
import basic.EQS.EQSPublicParam;
import basic.EQS.EQSPublicSecretKey;
import basic.EQS.EQSSignature;
import basic.PairingUtils;
import basic.access.parser.PolicySyntaxException;
import com.alibaba.fastjson.JSONObject;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import lombok.Getter;
import lombok.Setter;
import mytest.pass.TOABS.*;
import mytest.pun31.*;
import org.apache.commons.beanutils.BeanUtils;
import fceds.CPABE.AESCoder;

import java.util.*;


@Getter
@Setter
public class PASS {
    ABEPun31_asymmetric abePun31;
    EQS eqs;
    TOABS toabs;

    List<Element> abePun31_msk;
    Element toabs_msk;

    //������
    Element aesKey;
    PASSSanitizerPublicSecretKey sanK;

    public PASSMasterPublicKey setUp(Pairing pairing, Integer L, Integer n, Integer k, Set<String> allAttr, Integer d) throws Exception {
        //PCP-ABE��ʼ��
        abePun31 = new ABEPun31_asymmetric();
        Pun31MasterPublicKey pun31MasterPublicKey = abePun31.setup(pairing, n, k);
        PASSMasterPublicKey passMasterPublicKey = new PASSMasterPublicKey();
        BeanUtils.copyProperties(passMasterPublicKey, pun31MasterPublicKey);
        this.abePun31_msk = abePun31.getMsk();
        //EQS1��ʼ��
        eqs = new EQS();
        EQSPublicParam eqsPublicParam = eqs.bGGen(pairing, L);
        passMasterPublicKey.setL(L);
        passMasterPublicKey.setEqsPublicParam(eqsPublicParam);
        passMasterPublicKey.setPun31MasterPublicKey(pun31MasterPublicKey);

        //TOABS��ʼ��
        toabs = new TOABS();
        TOABSPublicKey toabsPublicKey = toabs.setUp(pairing, allAttr, d);//TOABS��ʼ��
        this.toabs_msk = toabs.getMsk();
        passMasterPublicKey.setToabsPublicKey(toabsPublicKey);
        return passMasterPublicKey;
    }

    public PASSSignerPublicSecretKey signKGen(Pairing pairing, PASSMasterPublicKey mpk, String id, Set<String> userAttr) {
        //EQS
        EQSPublicSecretKey eqsPublicSecretKey = eqs.keyGen(pairing, mpk.getEqsPublicParam());
        //TOABS
        TOABSUserPrivateKey toabsUserPrivateKey = toabs.keyGen(pairing, mpk.getToabsPublicKey(), toabs_msk, id, userAttr);
        PASSSignerPublicSecretKey signerPublicSecretKey =
                new PASSSignerPublicSecretKey(eqsPublicSecretKey.getEqsPublicKey(), eqsPublicSecretKey.getEqsSecretKey(), toabsUserPrivateKey);
        return signerPublicSecretKey;
    }

    public PASSSanitizerPublicSecretKey sanKGen(Pairing pairing, PASSMasterPublicKey mpk, String id, String[] userAttr) {
        //PCP-ABE
//        String[] ls = (String[]) new ArrayList(userAttr).toArray();
        Set<String> userAttrSet = new HashSet<>();
        Collections.addAll(userAttrSet, userAttr);
        Pun31UserPrivateKey pun31UserPrivateKey = abePun31.keyGen(pairing, mpk.getPun31MasterPublicKey(), abePun31_msk, userAttr);
        //TOABS
        TOABSUserPrivateKey toabsUserPrivateKey = toabs.keyGen(pairing, mpk.getToabsPublicKey(), toabs_msk, id, userAttrSet);
        PASSSanitizerPublicSecretKey sanitizerPublicSecretKey = new PASSSanitizerPublicSecretKey(pun31UserPrivateKey, toabsUserPrivateKey);
        this.sanK = sanitizerPublicSecretKey;
        return sanitizerPublicSecretKey;
    }

    //ǩ����ǩ�����
    public TOABSPartSignature signOut(Pairing pairing, PASSMasterPublicKey mpk, TOABSUserPrivateKey ok, Set<String> userAttr, Integer k, Set<String> omigaStar) {
        TOABSPartSignature toabsPartSignature = toabs.signOut(pairing, mpk.getToabsPublicKey(), ok, userAttr, k, omigaStar);
        return toabsPartSignature;
    }

    public PASSSignature sign(Pairing pairing, PASSMasterPublicKey mpk, PASSSignerPublicSecretKey signerSK, TOABSPartSignature outSignature,
                              String message, List<byte[]> messageByte, List<Integer> am, String policy, Map<String, Long> detailTime) throws Exception, PolicySyntaxException {
        //weak version
        long begin = System.currentTimeMillis();
        ArrayList<Element> Xi = new ArrayList<>();//EQS������Ϣ
        ArrayList<Element> Yi = new ArrayList<>();
        ArrayList<Element> yi = new ArrayList<>();
        Element tempxi;
        Element tempyi;
        Element temp;
        for (int i = 0; i < mpk.getL(); i++) {
            tempxi = pairing.getZr().newRandomElement().getImmutable();
            tempyi = pairing.getZr().newRandomElement().getImmutable();
            yi.add(tempyi);
            temp = mpk.getG().powZn(tempxi).getImmutable();
            Xi.add(temp);
            Yi.add(temp.powZn(tempyi).getImmutable());
        }
        EQSSignature u = eqs.sign(pairing, mpk.getEqsPublicParam(), Xi, signerSK.getSkDW());
        EQSSignature n = eqs.sign(pairing, mpk.getEqsPublicParam(), Yi, signerSK.getSkDW());
        long end = System.currentTimeMillis();
        detailTime.put("eqsTime",(end-begin));
        begin = System.currentTimeMillis();
        List<Element> Zi = new ArrayList<>();
        List<Element> zeTa_i = new ArrayList<>();
        List<byte[]> zeTa_iByte = new ArrayList<>();
        for (int i = 0; i < mpk.getL(); i++) {
            if (am.contains(i)) {
                zeTa_i.add(yi.get(i));
            } else {
                zeTa_i.add(pairing.getZr().newZeroElement().getImmutable());
            }
            byte[] bytei = String.valueOf(i).getBytes();
            byte[] bytem = messageByte.get(i);
            byte[] im = new byte[bytei.length + bytem.length];
            System.arraycopy(bytei, 0, im, 0, bytei.length);
            System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
            Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G2);
            Element sigma = Hm.powZn(yi.get(i)).getImmutable();
            Zi.add(sigma);//��Ҫʹ�ü���hash����H
            zeTa_iByte.add(sigma.toBytes());
        }
        end = System.currentTimeMillis();
        detailTime.put("blsTime",(end-begin));

        //PCP-ABE����
        begin = System.currentTimeMillis();
        JSONObject abeMsg = new JSONObject();
        abeMsg.put("adm", am);
        abeMsg.put("zeTai", zeTa_iByte);
        String abeMsg1 = abeMsg.toString();
        Element aesKey = pairing.getGT().newElementFromBytes(abeMsg1.getBytes()).getImmutable();
        this.aesKey = aesKey;
        Pun31CipherText C = abePun31.encrypt(pairing, mpk.getPun31MasterPublicKey(), policy, aesKey);
        byte[] aesCipher = AESCoder.encrypt(aesKey.toBytes(), abeMsg1.getBytes());
        end = System.currentTimeMillis();
        detailTime.put("abePun31Time",(end-begin));

        begin = System.currentTimeMillis();
        PASSSignature passSignature = new PASSSignature();
        passSignature.setU(u);
        passSignature.setN(n);
        passSignature.setZi(Zi);
        passSignature.setXi(Xi);
        passSignature.setYi(Yi);
        passSignature.setC(C);
        passSignature.setAesCipher(aesCipher);
        //strong version
        JSONObject toabsMsg = new JSONObject();
        String ee = passSignature.toString();
        toabsMsg.put("signature ", ee);
        toabsMsg.put("meassage", messageByte);
        String toabsMsg1 = toabsMsg.toString();
        TOABSSignature toabsSignature = toabs.sign(pairing, mpk.getToabsPublicKey(),
                signerSK.getToabsUserPrivateKey(), toabsMsg1.getBytes(), outSignature);
        end = System.currentTimeMillis();
        detailTime.put("toabsTime",(end-begin));

        passSignature.setSigma_TOABS(toabsSignature);
        passSignature.setZeTa_i(zeTa_i);
        passSignature.setMessage(message);
        passSignature.setMessageByte(messageByte);
        return passSignature;
    }

    //��������������
    public PASSSanitizerPublicSecretKey puncture(Pairing pairing, PASSMasterPublicKey mpk,
                                                 PASSSanitizerPublicSecretKey sanitizerSK, PASSSignature passSignature) {
        PASSSanitizerPublicSecretKey punSanitizerSK = sanitizerSK;
        Pun31UserPrivateKey pun31UserPrivateKey = abePun31.puncture(pairing, mpk.getPun31MasterPublicKey(), sanitizerSK.getPun31UserPrivateKey(), passSignature.getC());
        punSanitizerSK.setPun31UserPrivateKey(pun31UserPrivateKey);
        return punSanitizerSK;
    }

    //������ǩ�����
    public TOABSPartSignature sanitizeOut(Pairing pairing, PASSMasterPublicKey mpk, TOABSUserPrivateKey ok,
                                          Set<String> userAttr, Integer k, Set<String> omigaStar) {
        TOABSPartSignature toabsPartSignature = toabs.signOut(pairing, mpk.getToabsPublicKey(), ok, userAttr, k, omigaStar);
        return toabsPartSignature;
    }

    public PASSSignature sanitize(Pairing pairing, PASSMasterPublicKey mpk, PASSSignerPublicSecretKey signerPK, PASSSanitizerPublicSecretKey sanitizerSK,
                                  PASSSignature passSignature, String policy, List<Integer> dm, String messageChg, List<byte[]> messageByteChg,
                                  TOABSPartSignature sanOutSignature, Map<String, Long> detailTime) throws Exception {
        //PCP-ABE����
        long begin = System.currentTimeMillis();
        Element aesKey = abePun31.decrypt(pairing, mpk.getPun31MasterPublicKey(), sanitizerSK.getPun31UserPrivateKey(), passSignature.getC());
        if (aesKey == null) {
            return null;
        }
        String res = new String(AESCoder.decrypt(aesKey.toBytes(), passSignature.getAesCipher()));
        JSONObject abeMsg = JSONObject.parseObject(res);
        List<Integer> am = (List<Integer>) abeMsg.get("adm");
        long end = System.currentTimeMillis();
        detailTime.put("abePun31ChgTime",(end-begin));

        //EQS�޸�
        begin = System.currentTimeMillis();
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element rs = r.duplicate().mulZn(s).getImmutable();
        EQSSignature uChg = eqs.chgRep(pairing, mpk.getEqsPublicParam(), passSignature.getU(), r, signerPK.getPkDW());
        EQSSignature nChg = eqs.chgRep(pairing, mpk.getEqsPublicParam(), passSignature.getN(), rs, signerPK.getPkDW());
        ArrayList<Element> XiChg = uChg.getM();
        ArrayList<Element> YiChg = nChg.getM();
        end = System.currentTimeMillis();
        detailTime.put("eqsChgTime",(end-begin));
        begin = System.currentTimeMillis();
//        List<Element> zeTa_iChg =( List<Element>) abeMsg.get("zeTai");
        List<Element> zeTa_iChg = passSignature.getZeTa_i();
        List<Element> ZiChg = passSignature.getZi();
        List<byte[]> zeTa_iChgByte = new ArrayList<>();
        for (int i = 0; i < mpk.getL(); i++) {
            zeTa_iChg.set(i, zeTa_iChg.get(i).mul(s).getImmutable());
            zeTa_iChgByte.add(zeTa_iChg.get(i).toBytes());
            if (am.contains(i)) {
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = messageByteChg.get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G2);
                ZiChg.set(i, Hm.powZn(zeTa_iChg.get(i)).getImmutable());
            } else {
                ZiChg.set(i, ZiChg.get(i).duplicate().powZn(s).getImmutable());
            }
        }
        end = System.currentTimeMillis();
        detailTime.put("blsChgTime",(end-begin));

        //PCP-ABE�޸�
//        JSONObject abeMsg = new JSONObject();
//        abeMsg.put("adm",am);
        begin = System.currentTimeMillis();
        abeMsg.put("zeTai", zeTa_iChgByte);
        String abeMsg1 = abeMsg.toString();
        Element aesKeyChg = pairing.getGT().newElementFromBytes(abeMsg1.getBytes()).getImmutable();
        Pun31CipherText C = abePun31.encrypt(pairing, mpk.getPun31MasterPublicKey(), policy, aesKeyChg);
        //������ȷ��
//        Element reAesKeyChg = abePun31.decrypt(pairing,mpk.getPun31MasterPublicKey(),sanitizerSK.getPun31UserPrivateKey(),C);
//        if(reAesKeyChg.isEqual(aesKeyChg)){
//            System.out.println("111111111111111111");
//        }else{
//            System.out.println("000000000000000000");
//        }
        byte[] aesCipherChg = AESCoder.encrypt(aesKey.toBytes(), abeMsg1.getBytes());
        end = System.currentTimeMillis();
        detailTime.put("abePun31ChgTime",(end-begin));
        begin = System.currentTimeMillis();
        TempPASSSignature tempPASSSignature = new TempPASSSignature();
        tempPASSSignature.setU(uChg);
        tempPASSSignature.setN(nChg);
        tempPASSSignature.setZi(ZiChg);
        tempPASSSignature.setXi(XiChg);
        tempPASSSignature.setYi(YiChg);
        tempPASSSignature.setC(C);

        byte[] toabsMsg = PairingUtils.SerCipherParameter(tempPASSSignature);
//        JSONObject toabsMsg= new JSONObject();
//        String ee = passSignature.toString();
//        toabsMsg.put("signature ",ee);
//        toabsMsg.put("meassage",messageByteChg);
//        String toabsMsgChg1 = toabsMsg.toString();
        //strong version
        TOABSSignature toabsSignatureChg = toabs.sign(pairing, mpk.getToabsPublicKey(),
                sanitizerSK.getToabsUserPrivateKey(), toabsMsg, sanOutSignature);
        end = System.currentTimeMillis();
        detailTime.put("toabsChgTime",(end-begin));
        PASSSignature passSignatureChg = new PASSSignature();
        BeanUtils.copyProperties(passSignatureChg, tempPASSSignature);
//        passSignatureChg.setU(uChg);
//        passSignatureChg.setN(nChg);
//        passSignatureChg.setZi(ZiChg);
//        passSignatureChg.setXi(XiChg);
//        passSignatureChg.setYi(YiChg);
//        passSignatureChg.setC(C);
        passSignatureChg.setAesCipher(aesCipherChg);
        passSignatureChg.setSigma_TOABS(toabsSignatureChg);
        passSignatureChg.setZeTa_i(zeTa_iChg);
        passSignatureChg.setMessage(messageChg);
        passSignatureChg.setMessageByte(messageByteChg);
        return passSignatureChg;
    }

    public Boolean verify(Pairing pairing, PASSMasterPublicKey mpk, PASSSignerPublicSecretKey signerPK, PASSSanitizerPublicSecretKey sanitizerPK,
                          PASSSignature passSignature, String messageChg, List<byte[]> messageByteChg, Map<String, Long> detailTime) {
        //EQS��֤
        long begin = System.currentTimeMillis();
        Boolean eqsRes1 = eqs.verify(pairing, mpk.getEqsPublicParam(), passSignature.getU(), signerPK.getPkDW());
        Boolean eqsRes2 = eqs.verify(pairing, mpk.getEqsPublicParam(), passSignature.getN(), signerPK.getPkDW());
        long end = System.currentTimeMillis();
        detailTime.put("eqsVerifyTime",(end-begin));
        //�����֤
        begin = System.currentTimeMillis();
        Boolean bi = true;
        for (int i = 0; i < mpk.getL(); i++) {
            if (bi) {
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = passSignature.getMessageByte().get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G2);
                bi = pairing.pairing(passSignature.getXi().get(i), passSignature.getZi().get(i))
                        .isEqual(pairing.pairing(passSignature.getYi().get(i), Hm));
                if (!bi) {
                    break;
                }
            }
        }
        end = System.currentTimeMillis();
        detailTime.put("blsVerifyTime",(end-begin));
        //T0ABS��֤
        begin = System.currentTimeMillis();
        Boolean toabs3 = false;
        try {
            TempPASSSignature tempPASSSignature = new TempPASSSignature();
            tempPASSSignature.setU(passSignature.getU());
            tempPASSSignature.setN(passSignature.getN());
            tempPASSSignature.setZi(passSignature.getZi());
            tempPASSSignature.setXi(passSignature.getXi());
            tempPASSSignature.setYi(passSignature.getYi());
            tempPASSSignature.setC(passSignature.getC());
            byte[] toabsMsg = PairingUtils.SerCipherParameter(tempPASSSignature);
            toabs3 = toabs.verify(pairing, mpk.getToabsPublicKey(), passSignature.getSigma_TOABS(), toabsMsg) == 1 ? true : false;
            end = System.currentTimeMillis();
            detailTime.put("toabsVerifyTime",(end-begin));
        } catch (Exception e) {
            e.printStackTrace();
        }

        if (bi) {
            System.out.println("PASS pairing verify ok");
        } else {
            System.out.println("PASS pairing verify no");
            return false;
        }
        if (toabs3) {
            System.out.println("PASS toabs verify ok");
        } else {
            System.out.println("PASS toabs verify no");
            return false;
        }
        if (!eqsRes1) {
            System.out.println("PASS EQS1verify no");
            return false;
        } else if (!eqsRes2) {
            System.out.println("PASS EQS2 verify no");
            return false;
        } else {
            System.out.println("PASS EQS verify ok");
        }
        System.out.println("------------PASS verify ok--------------------------------------------------------");
        return true;
    }

    public String trace(Map<Element, String> st, PASSSignature passSignature) {
        String id = toabs.trace(st, passSignature.getSigma_TOABS());
        return id;
    }
}
