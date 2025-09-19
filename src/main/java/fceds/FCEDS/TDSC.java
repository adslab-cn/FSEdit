package fceds.FCEDS;

import basic.EQS.EQSPublicParam;
import basic.EQS.EQSSignature;
import basic.FAME.*;
import basic.PKE.AESCoder;
import basic.PairingUtils;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import basic.EQS.EQS;
import basic.EQS.EQSPublicSecretKey;
import fceds.tabs.TABS;
import fceds.tabs.TABSPublicParam;
import fceds.tabs.TABSSecretKey;
import fceds.tabs.TABSSignature;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

public class TDSC {
//    public int L = 0;//the message length
    public Field G, GT, Zr, H1, H2;
    public TDSCPublicParam mpk;
    public TDSCMasterSecretKey msk;
    FAMEMasterKey abe_msk;
    FAME abe;
    EQS eqs;
    TABS tabs;

    public TDSC(Pairing pairing) {
        TDSCPublicParam mpk = new TDSCPublicParam();
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element w =pairing.getG1().newRandomElement().getImmutable();
        Element h=pairing.getG2().newRandomElement().getImmutable();
        mpk.setG(g);
        mpk.setW(w);
        mpk.setH(h);
        //EQS
        eqs = new EQS();
//        abe = new FAME(pairing, pairing.getG1(), pairing.getG2(), pairing.getGT(), pairing.getZr());
        abe = new FAME();
        this.mpk = mpk;
    }

    public TDSCMasterSecretKey setup(Pairing pairing,Integer L) {
        TDSCMasterSecretKey msk = new TDSCMasterSecretKey();
        Element a1 =pairing.getZr().newRandomElement().getImmutable();
        Element a2 =pairing.getZr().newRandomElement().getImmutable();
        Element b1 =pairing.getZr().newRandomElement().getImmutable();
        Element b2 =pairing.getZr().newRandomElement().getImmutable();
        msk.setA1(a1);
        msk.setA2(a2);
        msk.setB1(b1);
        msk.setB2(b2);
        Element d1 = pairing.getZr().newRandomElement().getImmutable();
        Element d2 = pairing.getZr().newRandomElement().getImmutable();
        Element d3 = pairing.getZr().newRandomElement().getImmutable();
        Element d4 =  pairing.getZr().newRandomElement().getImmutable();
        Element gd1 = mpk.getG().powZn(d1).getImmutable();
        Element gd2 = mpk.getG().powZn(d2).getImmutable();
        Element gd3 = mpk.getG().powZn(d3).getImmutable();
        msk.setD4(d4);
        msk.setGd1(gd1);
        msk.setGd2(gd2);
        msk.setGd3(gd3);

        Element gd4 = mpk.getG().powZn(d4).getImmutable();
        Element ha1 = mpk.getH().powZn(a1).getImmutable();
        Element ha2 = mpk.getH().powZn(a2).getImmutable();
        mpk.setGd4(gd4);
        mpk.setHa1(ha1);
        mpk.setHa2(ha2);
        Element T1 =pairing.pairing(mpk.getG(), mpk.getH()).powZn(d1.mul(a1).add(d3)).getImmutable();
        Element T2 =pairing.pairing(mpk.getG(), mpk.getH()).powZn(d2.mul(a2).add(d3)).getImmutable();
        mpk.setT1(T1);
        mpk.setT2(T2);
        mpk.setL(L);
        //EQS
        EQSPublicParam eqsPublicParam = eqs.bGGen( pairing,L, mpk.getG(), mpk.getH());//EQS密钥生成
        mpk.setEqsPublicParam(eqsPublicParam);
        tabs = new TABS();
        TABSPublicParam tabsPublicParam = tabs.setup( pairing, mpk.getG(), mpk.getH(), d4);
        mpk.setTabsPublicParam(tabsPublicParam);
        FAMEPublicMasterKey publicMasterKey = abe.setup(pairing,mpk.getG(), mpk.getH(), new Element[] {a1,a2},new Element[] {ha1,ha2},new Element[] {b1,b2},new Element[] {gd1,gd2,gd3},new Element[] {T1,T2});
        mpk.setFamePublicKey(publicMasterKey.getFamePublicKey());
        this.abe_msk = publicMasterKey.getFameMasterKey();
        this.msk = msk;
        return msk;
    }

    /**
     * 数据拥有者密钥生成
     * @param mpk 主公钥
     * @param msk 主私钥
     * @param Sdw 签名者属性
     * @param aID 签名者身份id
     * @return 签名者公私钥
     * @throws NoSuchAlgorithmException
     */
    public DWPublicSecretKey kGenDW(Pairing pairing,TDSCPublicParam mpk, TDSCMasterSecretKey msk, String[] Sdw, String aID) throws NoSuchAlgorithmException {
        EQSPublicSecretKey eqsPublicSecretKey = eqs.keyGen(pairing,mpk.getEqsPublicParam());//自同构密钥生成
        TABSSecretKey tabsSecretKey = tabs.keyGen(pairing,mpk.getTabsPublicParam(),aID, Sdw);//TABS密钥生成
        DWPublicSecretKey dwPublicSecretKey = new DWPublicSecretKey(eqsPublicSecretKey.getEqsPublicKey(), eqsPublicSecretKey.getEqsSecretKey(), tabsSecretKey);
        return dwPublicSecretKey;
    }

    /**
     * 数据拥有者密钥生成
     * @param mpk 主公钥
     * @param msk 主公钥
     * @param Sau 净化器属性
     * @param aID 净化器身份id
     * @return 净化器属性私钥
     * @throws NoSuchAlgorithmException
     */
    public AUAttrSecretKey kGenAU(Pairing pairing,TDSCPublicParam mpk, TDSCMasterSecretKey msk, String[] Sau, String aID) throws NoSuchAlgorithmException {
        TABSSecretKey tabsSecretKey = tabs.keyGen(pairing,mpk.getTabsPublicParam(),aID, Sau);//TABS密钥生成
        FAMEAttrSecretKey fameSecretKey = abe.keygen(pairing,abe_msk,Sau);//ABE密钥生成
        AUAttrSecretKey auAttrSecretKey = new AUAttrSecretKey(tabsSecretKey, fameSecretKey);
        return auAttrSecretKey;
    }

    /**
     * 签名算法
     * @param tdscPublicParam
     * @param message 消息
     * @param policy cp-abe加密策略
     * @param dwPublicSecretKey 签名者私钥
     * @param am 允许的修改下标
     * @return 签名
     * @throws Exception
     */
    public TDSCSignature sign(Pairing pairing,TDSCPublicParam tdscPublicParam, String message,List<byte[]> messageByte, String policy,String[] absPolicy,
                              DWPublicSecretKey dwPublicSecretKey, List<Integer> am) throws Exception{
//        long begin = System.currentTimeMillis();
        ArrayList<Element> Xi = new ArrayList<>();//EQS加密消息
        ArrayList<Element> Yi = new ArrayList<>();
        ArrayList<Element> yi = new ArrayList<>();
        Element tempxi;
        Element tempyi;
        Element temp;
        for (int i = 0; i < mpk.getL(); i++) {
            tempxi = pairing.getZr().newRandomElement().getImmutable();
            tempyi = pairing.getZr().newRandomElement().getImmutable();
            yi.add(tempyi);
            temp = tdscPublicParam.getG().powZn(tempxi).getImmutable();
            Xi.add(temp);
            Yi.add( temp.powZn(tempyi).getImmutable() );
        }
//        long end = System.currentTimeMillis();
//        System.out.println("eqs签名时间1：" + String.valueOf(end - begin) + "ms");
//        begin = System.currentTimeMillis();
        EQSSignature u = eqs.sign(pairing,tdscPublicParam.getEqsPublicParam(),Xi, dwPublicSecretKey.getSkDW());
        EQSSignature n = eqs.sign(pairing,tdscPublicParam.getEqsPublicParam(),Yi, dwPublicSecretKey.getSkDW());
//        end = System.currentTimeMillis();
//        System.out.println("eqs签名时间2：" + String.valueOf(end - begin) + "ms");

        List<Element> sigma_i = new ArrayList<>();
        List<Element> zeTa_i = new ArrayList<>();
//        begin = System.currentTimeMillis();
        for (int i = 0; i < mpk.getL(); i++) {
            if (am.contains(i)) {
                zeTa_i.add(yi.get(i).getImmutable());
            } else {
                zeTa_i.add(pairing.getZr().newZeroElement().getImmutable());
            }
            byte[] bytei = String.valueOf(i).getBytes();
            byte[] bytem = messageByte.get(i);
            byte[] im = new byte[bytei.length + bytem.length];
            System.arraycopy(bytei, 0, im, 0, bytei.length);
            System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
            Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G2);
            sigma_i.add( Hm.powZn(yi.get(i)).getImmutable() );//需要使用加密hash函数H
        }
//        end = System.currentTimeMillis();
//        System.out.println("eqs签名时间3：" + String.valueOf(end - begin) + "ms");
        //ABE加密 am和P 以及ξi
//        begin = System.currentTimeMillis();
        JSONObject abeMsg = new JSONObject();
        abeMsg.put("adm",am);
        abeMsg.put("zeTa_i",zeTa_i);
        abeMsg.put("policy",policy);
        String abeMsg1 = abeMsg.toString();
//        String ams = am.stream().map(String::valueOf).collect(Collectors.joining(","));//List<Integer>转String
        Element aesKey = pairing.getGT().newRandomElement().getImmutable();
        FAMECipherText fameCipherText = abe.encrypt(pairing,mpk.getFamePublicKey(),policy,aesKey);//(ams+"-"+policy)
        byte[] aesBuf = AESCoder.encrypt(aesKey.toBytes(), abeMsg1.getBytes()); // AES encrypt
        fameCipherText.setAesBuf(aesBuf);
//        end = System.currentTimeMillis();
//        System.out.println("abe加密时间：" + String.valueOf(end - begin) + "ms");

        //TABS签名消息message
//        begin = System.currentTimeMillis();
//        String[] tpolicy = new String[]{"1", "3", "5", "7", "9"};
        TABSSignature sigma_ABS = tabs.sign(pairing,mpk.getTabsPublicParam(),message, dwPublicSecretKey.getAskdID_SDW(),3, absPolicy);//阈值为3
//        end = System.currentTimeMillis();
//        System.out.println("tabs签名时间：" + String.valueOf(end - begin) + "ms");

        TDSCSignature tdscSignature = new TDSCSignature();
        tdscSignature.setU(u);
        tdscSignature.setN(n);
        tdscSignature.setC(fameCipherText);
        tdscSignature.setXi(Xi);
        tdscSignature.setYi(Yi);
        tdscSignature.setSigma_ABS(sigma_ABS);
        tdscSignature.setSigma_i(sigma_i);
        tdscSignature.setZeTa_i(zeTa_i);
        tdscSignature.setMessage(message);
        tdscSignature.setMessageByte(messageByte);
        return tdscSignature;
    }

    /**
     * 净化算法
     * @param tdscPublicParam 公共参数
     * @param dwPublicSecretKey 签名者公钥
     * @param messageChg 净化后消息
     * @param policy cpabe加密策略
     * @param tdscSignature 原始签名
     * @param dm 修改消息的下标
     * @param auAttrSecretKey 净化器属性私钥
     * @return
     * @throws Exception
     */
    public TDSCSignature signChg(Pairing pairing,TDSCPublicParam tdscPublicParam, DWPublicSecretKey dwPublicSecretKey,
                                 String messageChg, List<byte[]> messageByteChg,String policy,String[] absPolicy, TDSCSignature tdscSignature, List<Integer> dm,
                                 AUAttrSecretKey auAttrSecretKey) throws Exception {
//        long begin = System.currentTimeMillis();
        //首先ABE解密处am,判断dm是否属于am
        Element aesKey_t = abe.decrypt(pairing,mpk.getFamePublicKey(),tdscSignature.getC(),auAttrSecretKey.getABE_AskaID_SAU());
        byte[] decryptmessage = AESCoder.decrypt(aesKey_t.toBytes(), tdscSignature.getC().getAesBuf());
        String msg = new String(decryptmessage);
        JSONObject msgObj = JSONObject.parseObject(msg);
        List<Integer> am = JSONArray.parseArray(msgObj.get("adm").toString()).toJavaList(Integer.class);
        boolean isValidChg = true;
        for(int i=0;i<dm.size();i++){
            if(!am.contains(dm.get(i))){
                isValidChg = false;
            }
        }
        if(!isValidChg){
            System.out.println("=========invalid message change==========");
            return null;
        }
//        long end = System.currentTimeMillis();
//        System.out.println("abe decrypt time：" + String.valueOf(end - begin) + "ms");
        //EQS修改
//        begin = System.currentTimeMillis();
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element rs = r.mulZn(s).getImmutable();
        EQSSignature uChg = eqs.chgRep(pairing,tdscPublicParam.getEqsPublicParam(),tdscSignature.getU(), r, dwPublicSecretKey.getPkDW());
        EQSSignature nChg = eqs.chgRep(pairing,tdscPublicParam.getEqsPublicParam(),tdscSignature.getN(), rs, dwPublicSecretKey.getPkDW());
        ArrayList<Element> Xi = new ArrayList<>(uChg.getM());
        ArrayList<Element> Yi = new ArrayList<>(nChg.getM());
//        end = System.currentTimeMillis();
//        System.out.println("eqs sanitize time1：" + String.valueOf(end - begin) + "ms");
//        begin = System.currentTimeMillis();

        List<Element> sigma_iChg = new ArrayList<>(tdscSignature.getSigma_i());
        List<Element> zeTa_iChg = new ArrayList<>(tdscSignature.getZeTa_i());
        for (int i = 0; i < mpk.getL(); i++) {
            if (am.contains(i)) {
                zeTa_iChg.set(i, zeTa_iChg.get(i).mul(s).getImmutable() );
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = messageByteChg.get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G2);
                sigma_iChg.set(i, Hm.powZn(zeTa_iChg.get(i)).getImmutable() );
            } else {
                sigma_iChg.set( i,sigma_iChg.get(i).powZn(s).getImmutable());
            }
        }
//        end = System.currentTimeMillis();
//        System.out.println("eqs sanitize time2：" + String.valueOf(end - begin) + "ms");
        //CP-ABE修改
//        begin = System.currentTimeMillis();
        JSONObject abeMsg = new JSONObject();
        abeMsg.put("adm",am);
        abeMsg.put("zeTa_i",zeTa_iChg);
        abeMsg.put("policy",policy);
        String abeMsg1 = abeMsg.toString();
        Element aesKey = pairing.getGT().newRandomElement().getImmutable();
        FAMECipherText fameCipherText = abe.encrypt(pairing,mpk.getFamePublicKey(),policy,aesKey);//(ams+"-"+policy)
        byte[] aesBuf = AESCoder.encrypt(aesKey.toBytes(), abeMsg1.getBytes()); // AES encrypt
        fameCipherText.setAesBuf(aesBuf);
//        end = System.currentTimeMillis();
//        System.out.println("abe sanitize time：" + String.valueOf(end - begin) + "ms");

        //TABS修改
//        begin = System.currentTimeMillis();
//        String[] tpolicy = new String[]{"1", "3", "5", "7", "9"};
        TABSSignature sigma_ABS = tabs.sign(pairing,mpk.getTabsPublicParam(),messageChg, auAttrSecretKey.getABS_AskaID_SAU(), 3, absPolicy);
//        end = System.currentTimeMillis();
//        System.out.println("tabs  sanitize time：" + String.valueOf(end - begin) + "ms");

        TDSCSignature tdscSignatureChg = new TDSCSignature();
        tdscSignatureChg.setU(uChg);
        tdscSignatureChg.setN(nChg);
        tdscSignatureChg.setC(fameCipherText);
        tdscSignatureChg.setXi(Xi);
        tdscSignatureChg.setYi(Yi);
        tdscSignatureChg.setSigma_ABS(sigma_ABS);
        tdscSignatureChg.setSigma_i(sigma_iChg);
        tdscSignatureChg.setZeTa_i(zeTa_iChg);
        tdscSignatureChg.setMessage(messageChg);
        tdscSignatureChg.setMessageByte(messageByteChg);
        return tdscSignatureChg;
    }
    /**
     * 验证算法
     * @param tdscPublicParam
     * @param dwPublicSecretKey
     * @param policy
     * @param message
     * @param tdscSignature
     * @param tabsSecretKey 签名者或者净化器的TABS属性私钥
     * @throws NoSuchAlgorithmException
     */
    public Boolean verify(Pairing pairing,TDSCPublicParam tdscPublicParam, DWPublicSecretKey dwPublicSecretKey,
                       String policy,String[] absPolicy, String message, TDSCSignature tdscSignature,
                       TABSSecretKey tabsSecretKey) throws NoSuchAlgorithmException {
        //EQS验证
//        long begin = System.currentTimeMillis();
        Boolean eqsRes1 = eqs.verify(pairing,tdscPublicParam.getEqsPublicParam(),tdscSignature.getU(), dwPublicSecretKey.getPkDW());
        Boolean eqsRes2 = eqs.verify(pairing,tdscPublicParam.getEqsPublicParam(),tdscSignature.getN(), dwPublicSecretKey.getPkDW());
        long end = System.currentTimeMillis();
//        System.out.println("eqs  verify time1：" + String.valueOf(end - begin) + "ms");
        //TABS验证
//        begin = System.currentTimeMillis();
//        String[] tpolicy = new String[]{"1", "3", "5", "7", "9"};
        Boolean tabsRes = tabs.verify(pairing,mpk.getTabsPublicParam(),tdscSignature.getSigma_ABS(), tdscSignature.getMessage(), 3, absPolicy, tabsSecretKey);
//        end = System.currentTimeMillis();
//        System.out.println("tabs  verify time1：" + String.valueOf(end - begin) + "ms");
        //配对验证
//        begin = System.currentTimeMillis();
        Boolean bi = true;
        for(int i=0;i<mpk.getL();i++){
            if(bi){
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = tdscSignature.getMessageByte().get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G2);
                bi = pairing.pairing(tdscSignature.getXi().get(i),tdscSignature.getSigma_i().get(i))
                        .isEqual(pairing.pairing(tdscSignature.getYi().get(i),Hm));
                if(!bi){
                    System.out.println("error occur: "+i);
                    break;
                }
            }
        }
//        end = System.currentTimeMillis();
//        System.out.println("eqs验证时间2：" + String.valueOf(end - begin) + "ms");
        if(!bi){
            System.out.println("TDSC 配对验证失败");
            return false;
        }
        if (!tabsRes) {
            System.out.println("TDSC tabs签名验证失败");
            return false;
        }
        if (!eqsRes1) {
            System.out.println("TDSC EQS签名1验证失败");
            return false;
        } else if (!eqsRes2) {
            System.out.println("TDSC EQS签名2验证失败");
            return false;
        }
//        else {
//            System.out.println("TDSC EQS签名验证ok");
//        }
        System.out.println("--------------TDSC verify success-------------");
        return true;
    }
    public String trace(TDSCPublicParam tdscPublicParam, TDSCSignature tdscSignature) {
        return tabs.trace(tdscSignature.getSigma_ABS(),tabs.tabsRevocationKey,tdscPublicParam.getTabsPublicParam(),tabs.idTable);
    }
    private static void elementFromString(Element h, String s)
            throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] digest = md.digest(s.getBytes());
        h.setFromHash(digest, 0, digest.length);
    }
}
