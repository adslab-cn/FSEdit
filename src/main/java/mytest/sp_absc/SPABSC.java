package mytest.sp_absc;

import basic.EQS.EQSPublicParam;
import basic.EQS.EQSPublicSecretKey;
import basic.EQS.EQSSignature;
import basic.EQS.EQS_G2Message_Mul;
import basic.FAME.*;
import basic.PKE.AESCoder;
import basic.PairParameterUtils;
import basic.PairingUtils;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import mytest.sp_absc.PABS.PABS;
import mytest.sp_absc.PABS.PABSAtrrKey;
import mytest.sp_absc.PABS.PABSPublicParam;
import mytest.sp_absc.PABS.PABSSignature;

import java.util.*;

/**
 * for 32-SEPub
 */
public class SPABSC {
    PABS pabs;
    FAME fame;
    EQS_G2Message_Mul eqs;

    //for byte
    byte[] taoTest;

    public SPABSCPublicParam setup(Pairing pairing, Integer L, int tmax, int n, int k) {
        fame = new FAME();
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element h = pairing.getG2().newRandomElement().getImmutable();
        FAMEPublicMasterKey publicMasterKey = fame.setup(pairing, g, h);
        pabs = new PABS();
        PABSPublicParam spk = pabs.setup(pairing, tmax, n, k);
        eqs = new EQS_G2Message_Mul();
        EQSPublicParam eqsPublicParam = eqs.bGGen(pairing, L+1, h, g);//EQS密钥生成
        SPABSCPublicParam spabscPublicParam = new SPABSCPublicParam(pairing,L, g, h, publicMasterKey, spk, eqsPublicParam);
        return spabscPublicParam;
    }

    public SPABSCEncryptionKey EKGen( SPABSCPublicParam spabscPublicParam, String[] attrS, Element[] S) {
        Pairing pairing = spabscPublicParam.getPairing();
        EQSPublicSecretKey eqsPublicSecretKey = eqs.keyGen(pairing, spabscPublicParam.getEqsPublicParam());
        PABSAtrrKey attrKey = pabs.keyGen(spabscPublicParam.getSpk(), attrS, S);
        SPABSCEncryptionKey encryptionKey = new SPABSCEncryptionKey(eqsPublicSecretKey.getEqsPublicKey(),eqsPublicSecretKey.getEqsSecretKey(), attrKey);
        return encryptionKey;
    }

    public SPABSCSanitizeKey SKGen(SPABSCPublicParam spabscPublicParam, String[] attrS, Element[] S) throws Exception {
        Pairing pairing = spabscPublicParam.getPairing();
        FAMEAttrSecretKey ask = fame.keygen(pairing, spabscPublicParam.getApk().getFameMasterKey(), attrS);
        PABSAtrrKey rks = pabs.keyGen(spabscPublicParam.getSpk(), attrS, S);
        SPABSCSanitizeKey sanitizeKey = new SPABSCSanitizeKey(ask, rks);
        return sanitizeKey;
    }

    public FAMEAttrSecretKey DKGen(SPABSCPublicParam spabscPublicParam, String[] attrS) throws Exception {
        Pairing pairing = spabscPublicParam.getPairing();
        FAMEAttrSecretKey ask = fame.keygen(pairing, spabscPublicParam.getApk().getFameMasterKey(), attrS);
        return ask;
    }

    public PABSCCipherText encrypt( SPABSCPublicParam spabscPublicParam, SPABSCEncryptionKey encryptionKey, String message, List<byte[]> messageByte,
                                   String encryptPolicy, String signPolicy, List<Integer> am, Map<String, Long> detailTime) throws Exception {
        Pairing pairing = spabscPublicParam.getPairing();
        long begin = System.currentTimeMillis();
        ArrayList<Element> Xi = new ArrayList<>();//EQS加密消息
        ArrayList<Element> Yi = new ArrayList<>();
        ArrayList<Element> yi = new ArrayList<>();
        Element tempxi;
        Element tempyi;
        Element temp;
        for (int i = 0; i < spabscPublicParam.getL()+1; i++) {
            tempxi = pairing.getZr().newRandomElement().getImmutable();
            tempyi = pairing.getZr().newRandomElement().getImmutable();
            yi.add(tempyi);
            temp = spabscPublicParam.getH().powZn(tempxi).getImmutable();
            Xi.add(temp);
            Yi.add(temp.powZn(tempyi).getImmutable());
        }
        EQSSignature u = eqs.sign(pairing, spabscPublicParam.getEqsPublicParam(), Xi, encryptionKey.getEqsSecretKey());
        EQSSignature n = eqs.sign(pairing, spabscPublicParam.getEqsPublicParam(), Yi, encryptionKey.getEqsSecretKey());
        long end = System.currentTimeMillis();
        detailTime.put("eqsTime", end - begin);

        List<Element> sigma_i = new ArrayList<>();
        List<Element> zeTa_i = new ArrayList<>();
        List<byte[]> zeTa_iByte = new ArrayList<>();
        begin = System.currentTimeMillis();
        for (int i = 0; i < spabscPublicParam.getL(); i++) {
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
            Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
            Element sigma = Hm.powZn(yi.get(i)).getImmutable();
            sigma_i.add(sigma);//需要使用加密hash函数H
            zeTa_iByte.add(zeTa_i.get(i).toBytes());
        }
        //used for message identifier tao
        Element tao = pairing.getG1().newRandomElement().getImmutable();
        byte[] bytei = String.valueOf(spabscPublicParam.getL()).getBytes();
        byte[] bytem = tao.toBytes();
        byte[] im = new byte[bytei.length + bytem.length];
        System.arraycopy(bytei, 0, im, 0, bytei.length);
        System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
        Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
        Element sigma = Hm.powZn( yi.get(spabscPublicParam.getL()) ).getImmutable();
        sigma_i.add(sigma);//需要使用加密hash函数H
        zeTa_i.add(pairing.getZr().newZeroElement().getImmutable());
        zeTa_iByte.add(sigma.toBytes());
        end = System.currentTimeMillis();
        detailTime.put("blsTime", end - begin);

        // pabs
        begin = System.currentTimeMillis();
        JSONObject absMsg = new JSONObject();
        byte[] epk = PairingUtils.SerCipherParameter(encryptionKey.getEqsPublicKey());
        absMsg.put("epk", epk);
        String taoStr = Base64.getEncoder().encodeToString(tao.toBytes());
        absMsg.put("tao",taoStr );
        taoTest = tao.toBytes();
        String absMsg1 = absMsg.toString();
        PABSSignature pabsSignature = pabs.sign(spabscPublicParam.getSpk(), encryptionKey.getAttrKey(), absMsg1, signPolicy);
        end = System.currentTimeMillis();
        detailTime.put("absTime", end - begin);
        //fame
        begin = System.currentTimeMillis();
        JSONObject abeMsg = new JSONObject();
        abeMsg.put("tao", taoStr);
        abeMsg.put("adm", am);
        abeMsg.put("zeTa_i", zeTa_iByte);
        Element r_cca = pairing.getG1().newRandomElement().getImmutable();
        abeMsg.put("r_cca",r_cca.toBytes());
        String abeMsg1 = abeMsg.toString();
        Element msg =pairing.getGT().newRandomElement().getImmutable();
        FAMECipherText fameCipherTextChg = fame.encrypt(pairing, spabscPublicParam.getApk().getFamePublicKey(),signPolicy, msg);//encrypt adm
        byte[] aesBuf = AESCoder.encrypt(msg.toBytes(), abeMsg1.getBytes()); // AES encrypt
        fameCipherTextChg.setAesBuf(aesBuf);
        JSONObject abeMsg_a = new JSONObject();
        abeMsg_a.put("message", message);
        abeMsg_a.put("r_cca", r_cca.toBytes());
        abeMsg_a.put("tao", taoStr);
        Element msgChg_a = pairing.getGT().newRandomElement().getImmutable();
        FAMECipherText fameCipherTextChg_a = fame.encrypt(pairing, spabscPublicParam.getApk().getFamePublicKey(),encryptPolicy, msgChg_a);//encrypt message
        byte[] aesBuf_a = AESCoder.encrypt(msgChg_a.toBytes(), abeMsg_a.toString().getBytes()); // AES encrypt
        fameCipherTextChg_a.setAesBuf(aesBuf_a);
        //used for CCA-security
        byte[] r_cca_byte = r_cca.toBytes();
        byte[] policy_byte = encryptPolicy.getBytes();
        byte[] rp_byte = new byte[r_cca_byte.length + policy_byte.length];
        System.arraycopy(r_cca_byte, 0, rp_byte , 0, r_cca_byte.length);
        System.arraycopy(policy_byte, 0, rp_byte , r_cca_byte.length, policy_byte.length);
        Element Hrp = PairingUtils.MapByteArrayToGroup(pairing, rp_byte, PairingUtils.PairingGroupType.G1);
        fameCipherTextChg_a.setH_cca(Hrp);

        PABSCCipherText cipherText = new PABSCCipherText(u, n, sigma_i, Xi, Yi, fameCipherTextChg,pabsSignature);
        cipherText.setC_a(fameCipherTextChg_a);
        cipherText.setZeTa_i(zeTa_i);
        cipherText.setMessage(message);
        cipherText.setMessageByte(messageByte);
        end = System.currentTimeMillis();
        detailTime.put("abeTime", end - begin);
        return cipherText;
    }

    public JSONObject decrypt(SPABSCPublicParam spabscPublicParam, PABSCCipherText pabscCipherText,
                          SPABSCEncryptionKey encryptionKey,FAMEAttrSecretKey ask, Map<String, Long> detailTime) throws Exception {
        Pairing pairing = spabscPublicParam.getPairing();
        long begin = System.currentTimeMillis();
        Element aesKey = fame.decrypt(pairing, spabscPublicParam.getApk().getFamePublicKey(),pabscCipherText.getC_a(),ask );
        byte[] decryptMessage = AESCoder.decrypt(aesKey.toBytes(), pabscCipherText.getC_a().getAesBuf());
        String msg = new String(decryptMessage);
        JSONObject decryptMsgObj = JSONObject.parseObject(msg);
        Element r_cca = pairing.getG1().newElementFromBytes(decryptMsgObj.getBytes("r_cca"));
        byte[] r_cca_byte = r_cca.toBytes();
        byte[] policy_byte = pabscCipherText.getC_a().getPolicy().getBytes();
        byte[] rp_byte = new byte[r_cca_byte.length + policy_byte.length];
        System.arraycopy(r_cca_byte, 0, rp_byte, 0, r_cca_byte.length);
        System.arraycopy(policy_byte, 0, rp_byte, r_cca_byte.length, policy_byte.length);
        Element Hrp = PairingUtils.MapByteArrayToGroup(pairing, rp_byte, PairingUtils.PairingGroupType.G1);
        if (!pabscCipherText.getC_a().getH_cca().isEqual(Hrp)) {
            System.out.println("==========ABE DECRYPT FAIL=========");
        }
        long end = System.currentTimeMillis();
        detailTime.put("abeDecTime", end - begin);
//        System.out.println("abe decrypt time：" + String.valueOf(end - begin) + "ms");
        //verify signature
        begin = System.currentTimeMillis();
        Boolean eqsRes1 = eqs.verify(pairing, spabscPublicParam.getEqsPublicParam(), pabscCipherText.getU(), encryptionKey.getEqsPublicKey());
        Boolean eqsRes2 = eqs.verify(pairing, spabscPublicParam.getEqsPublicParam(), pabscCipherText.getN(), encryptionKey.getEqsPublicKey());
        end = System.currentTimeMillis();
        detailTime.put("eqsVerifyTime", end - begin);
        begin = System.currentTimeMillis();
        JSONObject absMsg = new JSONObject();
        byte[] epk = PairingUtils.SerCipherParameter(encryptionKey.getEqsPublicKey());
        String taoStr = decryptMsgObj.get("tao").toString();
        byte[] taoByte = Base64.getDecoder().decode(taoStr);
        absMsg.put("epk", epk);
        absMsg.put("tao", taoByte);
        PABSSignature pabsSignature = pabscCipherText.getPabsSignature();
        Boolean pabsRes = pabs.verify(spabscPublicParam.getSpk(), pabsSignature.getPolicy(), pabsSignature, absMsg.toString());
        end = System.currentTimeMillis();
        detailTime.put("absVerifyTime", end - begin);
        begin = System.currentTimeMillis();
        Boolean bi = true;
        for(int i=0;i<spabscPublicParam.getL();i++){
            if(bi){
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = pabscCipherText.getMessageByte().get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
                bi = pairing.pairing(pabscCipherText.getSigma_i().get(i),pabscCipherText.getXi().get(i))
                        .isEqual(pairing.pairing(Hm,pabscCipherText.getYi().get(i)));
                if(!bi){
                    System.out.println("SPABSC verify error occur: "+i);
                    break;
                }
            }
        }
        //verify tao
        byte[] bytei = String.valueOf(spabscPublicParam.getL()).getBytes();
        byte[] bytem = taoByte;
        byte[] im = new byte[bytei.length + bytem.length];
        System.arraycopy(bytei, 0, im, 0, bytei.length);
        System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
        Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
        bi = pairing.pairing(pabscCipherText.getSigma_i().get(spabscPublicParam.getL()),pabscCipherText.getXi().get(spabscPublicParam.getL()))
                .isEqual(pairing.pairing(Hm,pabscCipherText.getYi().get( spabscPublicParam.getL() )));
        if(!bi){
            System.out.println("SPABSC verify error occur: "+spabscPublicParam.getL());
        }
        end = System.currentTimeMillis();
        detailTime.put("blsVerifyTime", end - begin);
        if(!bi){
            System.out.println("--------------SPABSC pairing verify -------------");
            return null;
        }
        if (!pabsRes) {
            System.out.println("--------------SPABSC pabs verify fail-------------");
            return null;
        }
        if (!eqsRes1) {
            System.out.println("--------------SPABSC EQS verify fail 1-------------");
            return null;
        } else if (!eqsRes2) {
            System.out.println("--------------SPABSC EQS verify fail 2-------------");
            return null;
        }
        else {
            System.out.println("--------------SPABSC decrypt ok--------------");
        }
        return decryptMsgObj;
    }

    public SPABSCSanitizeKey SkPun(SPABSCPublicParam spabscPublicParam,SPABSCSanitizeKey sanitizeKey,String message) {
        SPABSCSanitizeKey res = sanitizeKey;
        PABSAtrrKey pun = pabs.puncture(spabscPublicParam.getSpk(),sanitizeKey.getAttrKey(),message);
        res.setAttrKey(pun);
        return res;
    }

    public PABSCCipherText sanitize(SPABSCPublicParam spabscPublicParam, PABSCCipherText cipherText, SPABSCEncryptionKey encryptionKey,
                         SPABSCSanitizeKey sanitizeKey, String messageChg, List<byte[]> messageByteChg, String signPolicy,
                         List<Integer> dm, Map<String, Long> detailTime) throws Exception {
        Pairing pairing = spabscPublicParam.getPairing();
        long begin = System.currentTimeMillis();
//        Map<String, Long> detail= new HashMap<>();
//        JSONObject decryptMsgObj =  decrypt(spabscPublicParam,cipherText,encryptionKey,sanitizeKey.getAsk(),detail);
//        if(decryptMsgObj==null){
//            System.out.println("=========decrypt fail, sanitize fail==========");
//            return null;
//        }
        Element aesk = fame.decrypt(pairing,spabscPublicParam.getApk().getFamePublicKey(),cipherText.getC(),sanitizeKey.getAsk());
        byte[] decryptMessage = AESCoder.decrypt(aesk.toBytes(), cipherText.getC().getAesBuf());
        String msg = new String(decryptMessage);
        JSONObject decryptMsgObj = JSONObject.parseObject(msg);
        List<Integer> am = JSONArray.parseArray(decryptMsgObj.get("adm").toString()).toJavaList(Integer.class);
        Element aesk_a = fame.decrypt(pairing,spabscPublicParam.getApk().getFamePublicKey(),cipherText.getC_a(),sanitizeKey.getAsk());
        byte[] decryptMessage_a = AESCoder.decrypt(aesk_a.toBytes(), cipherText.getC_a().getAesBuf());
        String msg_a = new String(decryptMessage_a);
        JSONObject decryptMsgObj_a = JSONObject.parseObject(msg_a);
        String taoStr = decryptMsgObj_a.get("tao").toString();
        long end = System.currentTimeMillis();
        detailTime.put("abeDecTime", end - begin);

//        System.out.println("abe decrypt time：" + String.valueOf(end - begin) + "ms");
        //EQS修改
        begin = System.currentTimeMillis();
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element rs = r.mulZn(s).getImmutable();
        EQSSignature uChg = eqs.chgRep(pairing, spabscPublicParam.getEqsPublicParam(), cipherText.getU(), r, encryptionKey.getEqsPublicKey());
        EQSSignature nChg = eqs.chgRep(pairing, spabscPublicParam.getEqsPublicParam(), cipherText.getN(), rs, encryptionKey.getEqsPublicKey());
        ArrayList<Element> Xi = new ArrayList<>(uChg.getM());
        ArrayList<Element> Yi = new ArrayList<>(nChg.getM());
        end = System.currentTimeMillis();
        detailTime.put("eqsChgTime", end - begin);
//        System.out.println("eqs sanitize time1：" + String.valueOf(end - begin) + "ms");
        begin = System.currentTimeMillis();
        List<Element> sigma_iChg = new ArrayList<>(cipherText.getSigma_i());
        List<Element> zeTa_iChg = new ArrayList<>(cipherText.getZeTa_i());
        List<byte[]> zeTa_iChgByte = new ArrayList<>();
        for (int i = 0; i < spabscPublicParam.getL(); i++) {
            zeTa_iChg.set(i, zeTa_iChg.get(i).mul(s).getImmutable());
            zeTa_iChgByte.add(zeTa_iChg.get(i).toBytes());
            if (am.contains(i)) {
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = messageByteChg.get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
                sigma_iChg.set(i, Hm.powZn(zeTa_iChg.get(i)).getImmutable());
            } else {
                sigma_iChg.set(i, sigma_iChg.get(i).powZn(s).getImmutable());
            }
        }
        //change tao
        zeTa_iChg.set(spabscPublicParam.getL(), zeTa_iChg.get(spabscPublicParam.getL()).mul(s).getImmutable());
        zeTa_iChgByte.add(zeTa_iChg.get(spabscPublicParam.getL()).toBytes());
        sigma_iChg.set(spabscPublicParam.getL(), sigma_iChg.get(spabscPublicParam.getL()).powZn(s).getImmutable());

        end = System.currentTimeMillis();
        detailTime.put("blsChgTime", end - begin);
        // pabs
        begin = System.currentTimeMillis();
        JSONObject absMsg = new JSONObject();
        byte[] epk = PairingUtils.SerCipherParameter(encryptionKey.getEqsPublicKey());
        absMsg.put("epk", epk);
        absMsg.put("tao", taoStr);
        String absMsg1 = absMsg.toString();
        PABSSignature pabsSignature = pabs.sign(spabscPublicParam.getSpk(), sanitizeKey.getAttrKey(), absMsg1, signPolicy);
        end = System.currentTimeMillis();
        detailTime.put("absChgTime", end - begin);
        //fame
        begin = System.currentTimeMillis();
//        JSONObject abeMsg = new JSONObject();
//        abeMsg.put("message", messageChg);
//        abeMsg.put("tao", taoStr);
//        abeMsg.put("adm", am);
//        abeMsg.put("zeTa_i", zeTa_iChgByte);
        Element r_cca1 = pairing.getG1().newRandomElement().getImmutable();
//        abeMsg.put("r_cca",r_cca1.toBytes());
//        String abeMsg1 = abeMsg.toString();
//        Element msgChg =pairing.getGT().newRandomElement().getImmutable();
//        FAMECipherText fameCipherText = fame.encrypt(pairing,spabscPublicParam.getApk().getFamePublicKey(), cipherText.getC().getPolicy(), msgChg);
//        byte[] aesBuf = AESCoder.encrypt(msgChg.toBytes(), abeMsg1.getBytes()); // AES encrypt
//        fameCipherText.setAesBuf(aesBuf);
//        Element msgChg_a =pairing.getGT().newRandomElement().getImmutable();
//        FAMECipherText fameCipherTextChg_a = fame.encrypt(pairing, spabscPublicParam.getApk().getFamePublicKey(),cipherText.getC_a().getPolicy(), msgChg_a);//encrypt message
//        byte[] aesBufChg_a = AESCoder.encrypt(msgChg_a.toBytes(), messageChg.getBytes()); // AES encrypt
//        fameCipherTextChg_a.setAesBuf(aesBufChg_a);

        JSONObject abeMsg = new JSONObject();
        abeMsg.put("tao", taoStr);
        abeMsg.put("adm", am);
        abeMsg.put("zeTa_i", zeTa_iChgByte);
        Element r_cca = pairing.getG1().newRandomElement().getImmutable();
        abeMsg.put("r_cca",r_cca.toBytes());
        String abeMsg1 = abeMsg.toString();
        Element msgChg =pairing.getGT().newRandomElement().getImmutable();
        FAMECipherText fameCipherText = fame.encrypt(pairing, spabscPublicParam.getApk().getFamePublicKey(),cipherText.getC().getPolicy(), msgChg);//encrypt adm
        byte[] aesBuf = AESCoder.encrypt(msgChg.toBytes(), abeMsg1.getBytes()); // AES encrypt
        fameCipherText.setAesBuf(aesBuf);
        JSONObject abeMsg_a = new JSONObject();
        abeMsg_a.put("message", messageChg);
        abeMsg_a.put("r_cca", r_cca.toBytes());
        abeMsg_a.put("tao", taoStr);
        Element msgChg_a = pairing.getGT().newRandomElement().getImmutable();
        FAMECipherText fameCipherTextChg_a = fame.encrypt(pairing, spabscPublicParam.getApk().getFamePublicKey(),cipherText.getC_a().getPolicy(), msgChg_a);//encrypt message
        byte[] aesBufChg_a = AESCoder.encrypt(msgChg_a.toBytes(), abeMsg_a.toString().getBytes()); // AES encrypt
        fameCipherTextChg_a.setAesBuf(aesBufChg_a);
        //used for CCA-security
        byte[] r_cca_byte1 = r_cca1.toBytes();
        byte[] policy_byte1 = cipherText.getC_a().getPolicy().getBytes();
        byte[] rp_byte1 = new byte[r_cca_byte1.length + policy_byte1.length];
        System.arraycopy(r_cca_byte1, 0, rp_byte1 , 0, r_cca_byte1.length);
        System.arraycopy(policy_byte1, 0, rp_byte1 , r_cca_byte1.length, policy_byte1.length);
        Element Hrp1 = PairingUtils.MapByteArrayToGroup(pairing, rp_byte1, PairingUtils.PairingGroupType.G1);
        fameCipherTextChg_a.setH_cca(Hrp1);
        end = System.currentTimeMillis();
        detailTime.put("abeChgTime", end - begin);
        PABSCCipherText pabscCipherText = new PABSCCipherText(uChg, nChg, sigma_iChg, Xi, Yi, fameCipherText,pabsSignature);
        pabscCipherText.setC_a(fameCipherTextChg_a);
        pabscCipherText.setZeTa_i(zeTa_iChg);
        pabscCipherText.setMessage(messageChg);
        pabscCipherText.setMessageByte(messageByteChg);
        return pabscCipherText;
    }
    public static void main(String[] args){
        Pairing pairing = PairParameterUtils.getPairingFromString("d_param");
        SPABSC spabsc = new SPABSC();
        SPABSCPublicParam spabscPublicParam = spabsc.setup(pairing,10,4,50,10);
//        String signPolicy = "1 and 2 and 3 and 4";
        String signPolicy = "5 and 6 and 7 and 8";
        String encryptPolicy = "((1 and 2 and 3 and 4) or (5 and 6 and 7 and 8))";
        String[] decryptAttr = new String[]{"1","2","3","4"};
        String[] signAttr = new String[]{"5","6","7","8"};
        Element[] S = new Element[4];
        for(int i=1;i<signAttr.length+1;i++){
            S[i-1] = pairing.getZr().newElement(i+4).getImmutable();
        }
        List<Integer> am = new ArrayList<>(Arrays.asList(0,1,2));
        String message="00,11,22,33,44,55,66,77,88,99";
        String[] re = message.split(",");
        List<byte[]> m = new ArrayList<>();
        for(int i=0;i<re.length;i++){
            m.add(re[i].getBytes());
        }
        List<Integer> dm = new ArrayList<>(Arrays.asList(0,1));//允许修改的消息的下标
        String messageChg="01,10,22,33,44,55,66,77,88,99";
        List<byte[]> msan = m;
        msan.set(0,"01".getBytes());
        msan.set(1,"10".getBytes());
        Map<String, Long> detailTime = new HashMap<>();
        try {
            SPABSCEncryptionKey encryptionKey = spabsc.EKGen(spabscPublicParam,signAttr,S);
            SPABSCSanitizeKey sanitizeKey = spabsc.SKGen(spabscPublicParam,signAttr,S);
            FAMEAttrSecretKey decryptKey = spabsc.DKGen(spabscPublicParam,decryptAttr);

            PABSCCipherText cipherText = spabsc.encrypt(spabscPublicParam,encryptionKey,message,m,encryptPolicy,signPolicy,am,detailTime);
//            JSONObject re1 = spabsc.decrypt(spabscPublicParam,cipherText,encryptionKey,decryptKey,detailTime);
            PABSCCipherText cipherTextChg = spabsc.sanitize(spabscPublicParam,cipherText,encryptionKey,sanitizeKey,messageChg,msan,signPolicy,dm,detailTime);
            JSONObject re2 = spabsc.decrypt(spabscPublicParam,cipherTextChg,encryptionKey,decryptKey,detailTime);

        }catch (Exception e){
            e.printStackTrace();
        }

    }
}
