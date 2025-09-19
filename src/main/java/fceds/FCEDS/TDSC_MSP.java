package fceds.FCEDS;

import basic.EQS.*;
import basic.FAME.*;
import basic.PKE.AESCoder;
import basic.PairingUtils;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import fceds.tabs.*;
import java.security.NoSuchAlgorithmException;
import java.util.*;

//used for EQS(use asymmetric group) sign the message form G2 and tabs(use symmetric group) use MSP as its policy in TDSC
public class TDSC_MSP {
    public Field G, GT, Zr, H1, H2;
    public TDSCPublicParam mpk;
    public TDSCMasterSecretKey msk;
    FAMEMasterKey abe_msk;
    FAME abe;
    EQS_G2Message_Mul eqs;
//    TABS_MSP tabs;
    TABS_MSP_Prime tabs;//used for unlinkability of tabs
    PairingParameters typeA1Params; //used for tabs symmetric prime order

    public TDSC_MSP(Pairing pairing,PairingParameters typeA1Params) {
        TDSCPublicParam mpk = new TDSCPublicParam();
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element w =pairing.getG1().newRandomElement().getImmutable();
        Element h=pairing.getG2().newRandomElement().getImmutable();
        mpk.setG(g);
        mpk.setW(w);
        mpk.setH(h);
        //EQS
        eqs = new EQS_G2Message_Mul();
        abe = new FAME();
        this.mpk = mpk;
        this.typeA1Params =typeA1Params;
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
        EQSPublicParam eqsPublicParam = eqs.bGGen( pairing,L, mpk.getH(), mpk.getG());//EQS密钥生成
        mpk.setEqsPublicParam(eqsPublicParam);
//        tabs = new TABS_MSP();
        tabs = new TABS_MSP_Prime();
        TABSPublicParam tabsPublicParam = tabs.setup(typeA1Params);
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
        EQSPublicSecretKey eqsPublicSecretKey = eqs.keyGen(pairing,mpk.getEqsPublicParam());//EQS密钥生成
        TABSSecretKey tabsSecretKey = tabs.keyGen(mpk.getTabsPublicParam(),aID, Sdw);//TABS密钥生成
        DWPublicSecretKey dwPublicSecretKey = new DWPublicSecretKey(eqsPublicSecretKey.getEqsPublicKey(), eqsPublicSecretKey.getEqsSecretKey(), tabsSecretKey);
        return dwPublicSecretKey;
    }

    /**
     * 数据净化器密钥生成
     * @param mpk 主公钥
     * @param msk 主公钥
     * @param Sau 净化器属性
     * @param aID 净化器身份id
     * @return 净化器属性私钥
     * @throws NoSuchAlgorithmException
     */
    public AUAttrSecretKey kGenAU(Pairing pairing,TDSCPublicParam mpk, TDSCMasterSecretKey msk, String[] Sau, String aID) throws NoSuchAlgorithmException {
        TABSSecretKey tabsSecretKey = tabs.keyGen(mpk.getTabsPublicParam(),aID, Sau);//TABS密钥生成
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
    public TDSCSignature sign(Pairing pairing, TDSCPublicParam tdscPublicParam, String message, List<byte[]> messageByte, String policy,
                              DWPublicSecretKey dwPublicSecretKey, List<Integer> am,Map<String, Long> detailTime) throws Exception{
        long begin = System.currentTimeMillis();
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
            temp = tdscPublicParam.getH().powZn(tempxi).getImmutable();
            Xi.add(temp);
            Yi.add( temp.powZn(tempyi).getImmutable() );
        }
        EQSSignature u = eqs.sign(pairing,tdscPublicParam.getEqsPublicParam(),Xi, dwPublicSecretKey.getSkDW());
        EQSSignature n = eqs.sign(pairing,tdscPublicParam.getEqsPublicParam(),Yi, dwPublicSecretKey.getSkDW());
        long end = System.currentTimeMillis();
        detailTime.put("eqsTime",end-begin);

        List<Element> sigma_i = new ArrayList<>();
        List<Element> zeTa_i = new ArrayList<>();
        List<byte[]> zeTa_iByte = new ArrayList<>();
        begin = System.currentTimeMillis();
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
            Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
            Element sigma = Hm.powZn(yi.get(i)).getImmutable();
            sigma_i.add( sigma);//需要使用加密hash函数H
            zeTa_iByte.add(zeTa_i.get(i).toBytes());
        }
        end = System.currentTimeMillis();
        detailTime.put("blsTime",end-begin);
//        System.out.println("eqs签名时间3：" + String.valueOf(end - begin) + "ms");
        //ABE加密 am和P 以及ξi
        begin = System.currentTimeMillis();
        JSONObject abeMsg = new JSONObject();
        abeMsg.put("adm",am);
        abeMsg.put("zeTa_i",zeTa_iByte);
        abeMsg.put("policy",policy);
        Element r_cca = pairing.getG1().newRandomElement().getImmutable();
        abeMsg.put("r_cca",r_cca.toBytes());
        String abeMsg1 = abeMsg.toString();
        Element msg= pairing.getGT().newRandomElement().getImmutable();
        FAMECipherText fameCipherText = abe.encrypt(pairing,mpk.getFamePublicKey(),policy,msg);//(ams+"-"+policy)
        byte[] aesBuf = AESCoder.encrypt(msg.toBytes(), abeMsg1.getBytes()); // AES encrypt
        fameCipherText.setAesBuf(aesBuf);
        //used for CCA-security
        byte[] r_cca_byte = r_cca.toBytes();
        byte[] policy_byte = policy.getBytes();
        byte[] rp_byte = new byte[r_cca_byte.length + policy_byte.length];
        System.arraycopy(r_cca_byte, 0, rp_byte , 0, r_cca_byte.length);
        System.arraycopy(policy_byte, 0, rp_byte , r_cca_byte.length, policy_byte.length);
        Element Hrp = PairingUtils.MapByteArrayToGroup(pairing, rp_byte, PairingUtils.PairingGroupType.G1);
        fameCipherText.setH_cca(Hrp);

        end = System.currentTimeMillis();
        detailTime.put("abeTime",end-begin);
//        System.out.println("abe加密时间：" + String.valueOf(end - begin) + "ms");

        //TABS签名消息message
        begin = System.currentTimeMillis();
        String [] absPolicy = policy.split(" and ");
        TABSSignature sigma_ABS = tabs.sign(mpk.getTabsPublicParam(),message.getBytes(), dwPublicSecretKey.getAskdID_SDW(),absPolicy.length, absPolicy);
//        if(tabs.verify(mpk.getTabsPublicParam(),sigma_ABS, message, absPolicy.length, absPolicy)){
//            System.out.println("SIGN tabs   verify：" + " ok");
//        }else {
//            System.out.println("SIGN tabs   verify：" + " nO");
//        }
        end = System.currentTimeMillis();
        detailTime.put("absTime",end-begin);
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
                                 String messageChg, List<byte[]> messageByteChg,String policy, TDSCSignature tdscSignature, List<Integer> dm,
                                 AUAttrSecretKey auAttrSecretKey,Map<String, Long> detailTime) throws Exception {
        long begin = System.currentTimeMillis();
//        Map<String, Long> detail = new HashMap<>();
//        Boolean res = verify(pairing, tdscPublicParam,  dwPublicSecretKey, policy,tdscSignature.getMessage(),  tdscSignature,detail);
//        if(!res){
//            System.out.println("=========verify fail, sanitize fail============");
////            return null;
//        }
        long end = System.currentTimeMillis();
        detailTime.put("verifyTime",end-begin);

        begin = System.currentTimeMillis();
        Element aesKey = abe.decrypt(pairing,mpk.getFamePublicKey(),tdscSignature.getC(),auAttrSecretKey.getABE_AskaID_SAU());
        byte[] decryptmessage = AESCoder.decrypt(aesKey.toBytes(), tdscSignature.getC().getAesBuf());
        String msg = new String(decryptmessage);
        JSONObject msgObj = JSONObject.parseObject(msg);
        List<Integer> am = JSONArray.parseArray(msgObj.get("adm").toString()).toJavaList(Integer.class);
        Element r_cca = pairing.getG1().newElementFromBytes(msgObj.getBytes("r_cca"));
        byte[] r_cca_byte = r_cca.toBytes();
        byte[] policy_byte = policy.getBytes();
        byte[] rp_byte = new byte[r_cca_byte.length + policy_byte.length];
        System.arraycopy(r_cca_byte, 0, rp_byte , 0, r_cca_byte.length);
        System.arraycopy(policy_byte, 0, rp_byte , r_cca_byte.length, policy_byte.length);
        Element Hrp = PairingUtils.MapByteArrayToGroup(pairing, rp_byte, PairingUtils.PairingGroupType.G1);
        if(!tdscSignature.getC().getH_cca().isEqual(Hrp)){
            System.out.println("ABE DECRYPT FAIL");
        }
        end = System.currentTimeMillis();
        detailTime.put("abeDecTime",end-begin);
//        System.out.println("abe decrypt time：" + String.valueOf(end - begin) + "ms");
        //EQS修改
        begin = System.currentTimeMillis();
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element rs = r.mulZn(s).getImmutable();
        EQSSignature uChg = eqs.chgRep(pairing,tdscPublicParam.getEqsPublicParam(),tdscSignature.getU(), r, dwPublicSecretKey.getPkDW());
        EQSSignature nChg = eqs.chgRep(pairing,tdscPublicParam.getEqsPublicParam(),tdscSignature.getN(), rs, dwPublicSecretKey.getPkDW());
        ArrayList<Element> Xi = new ArrayList<>(uChg.getM());
        ArrayList<Element> Yi = new ArrayList<>(nChg.getM());
        end = System.currentTimeMillis();
        detailTime.put("eqsChgTime",end-begin);
//        System.out.println("eqs sanitize time1：" + String.valueOf(end - begin) + "ms");
        begin = System.currentTimeMillis();
        List<Element> sigma_iChg = new ArrayList<>(tdscSignature.getSigma_i());
        List<Element> zeTa_iChg = new ArrayList<>(tdscSignature.getZeTa_i());
        List<byte[]> zeTa_iChgByte = new ArrayList<>();
        for (int i = 0; i < mpk.getL(); i++) {
            zeTa_iChg.set(i, zeTa_iChg.get(i).mul(s).getImmutable() );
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
                sigma_iChg.set( i,sigma_iChg.get(i).powZn(s).getImmutable());
            }
        }
        end = System.currentTimeMillis();
        detailTime.put("blsChgTime",end-begin);
//        System.out.println("eqs sanitize time2：" + String.valueOf(end - begin) + "ms");
        //CP-ABE修改
        begin = System.currentTimeMillis();
        JSONObject abeMsg = new JSONObject();
        abeMsg.put("adm",am);
        abeMsg.put("zeTa_i",zeTa_iChgByte);
        abeMsg.put("policy",policy);
        Element r_cca1 = pairing.getG1().newRandomElement().getImmutable();
        abeMsg.put("r_cca",r_cca1.toBytes());
        String abeMsg1 = abeMsg.toString();
        Element aesKey_t = pairing.getGT().newRandomElement().getImmutable();
        FAMECipherText fameCipherText = abe.encrypt(pairing,mpk.getFamePublicKey(),policy,aesKey_t);// abe encrypt aes key
        byte[] aesBuf = AESCoder.encrypt(aesKey_t.toBytes(), abeMsg1.getBytes()); // AES encrypt
        fameCipherText.setAesBuf(aesBuf);
        //used for cca security
        byte[] r_cca_byte1 = r_cca1.toBytes();
        byte[] policy_byte1 = policy.getBytes();
        byte[] rp_byte1 = new byte[r_cca_byte1.length + policy_byte1.length];
        System.arraycopy(r_cca_byte1, 0, rp_byte1 , 0, r_cca_byte1.length);
        System.arraycopy(policy_byte1, 0, rp_byte1 , r_cca_byte1.length, policy_byte.length);
        Element Hrp1 = PairingUtils.MapByteArrayToGroup(pairing, rp_byte1, PairingUtils.PairingGroupType.G1);
        fameCipherText.setH_cca(Hrp1);

        end = System.currentTimeMillis();
        detailTime.put("abeChgTime",end-begin);
//        System.out.println("abe sanitize time：" + String.valueOf(end - begin) + "ms");

        //TABS修改
        begin = System.currentTimeMillis();
        String[] absPolicy = policy.split(" and ");
        TABSSignature sigma_ABS = tabs.sign(mpk.getTabsPublicParam(),messageChg.getBytes(), auAttrSecretKey.getABS_AskaID_SAU(), absPolicy.length, absPolicy);
//        if(tabs.verify(mpk.getTabsPublicParam(),sigma_ABS, messageChg, absPolicy.length, absPolicy)){
//            System.out.println("SANITIZE tabs   verify：" + " ok");
//        }else {
//            System.out.println("SANITIZE tabs   verify：" + " nO");
//        }
        end = System.currentTimeMillis();
        detailTime.put("absChgTime",end-begin);
        System.out.println("tabs  sanitize time：" + String.valueOf(end - begin) + "ms");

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
     * @throws NoSuchAlgorithmException
     */
    public Boolean verify(Pairing pairing,TDSCPublicParam tdscPublicParam, DWPublicSecretKey dwPublicSecretKey,
                          String policy, String message, TDSCSignature tdscSignature,Map<String, Long> detailTime) throws NoSuchAlgorithmException {
        //EQS验证
        long begin = System.currentTimeMillis();
        Boolean eqsRes1 = eqs.verify(pairing,tdscPublicParam.getEqsPublicParam(),tdscSignature.getU(), dwPublicSecretKey.getPkDW());
        Boolean eqsRes2 = eqs.verify(pairing,tdscPublicParam.getEqsPublicParam(),tdscSignature.getN(), dwPublicSecretKey.getPkDW());
        long end = System.currentTimeMillis();
        detailTime.put("eqsVerifyTime",end-begin);
        System.out.println("eqs  verify time1：" + String.valueOf(end - begin) + "ms");
        //TABS验证
        begin = System.currentTimeMillis();
        String[] absPolicy = policy.split(" and ");
        Boolean tabsRes = tabs.verify(mpk.getTabsPublicParam(),tdscSignature.getSigma_ABS(), tdscSignature.getMessage(), absPolicy.length, absPolicy);
//        if(tabsRes){
//            System.out.println("VERIFY tabs   verify：" + " ok");
//        }else {
//            System.out.println("VERIFY tabs   verify：" + " nO");
//        }
        end = System.currentTimeMillis();
        detailTime.put("absVerifyTime",end-begin);
//        System.out.println("tabs  verify time1：" + String.valueOf(end - begin) + "ms");
        //配对验证
        begin = System.currentTimeMillis();
        Boolean bi = true;
        for(int i=0;i<mpk.getL();i++){
            if(bi){
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = tdscSignature.getMessageByte().get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G1);
                bi = pairing.pairing(tdscSignature.getSigma_i().get(i),tdscSignature.getXi().get(i))
                        .isEqual(pairing.pairing(Hm,tdscSignature.getYi().get(i)));
                if(!bi){
                    System.out.println("TDSC verify error occur: "+i);
                    break;
                }
            }
        }
        end = System.currentTimeMillis();
        detailTime.put("blsVerifyTime",(end-begin));
//        System.out.println("eqs验证时间2：" + String.valueOf(end - begin) + "ms");
        if(!bi){
            System.out.println("--------------TDSC 配对验证失败-------------");
            return false;
        }
        if (!tabsRes) {
            System.out.println("--------------TDSC tabs签名验证失败-------------");
            return false;
        }
        if (!eqsRes1) {
            System.out.println("--------------TDSC EQS签名1验证失败-------------");
            return false;
        } else if (!eqsRes2) {
            System.out.println("--------------TDSC EQS签名2验证失败-------------");
            return false;
        } else {
            System.out.println("TDSC EQS签名验证ok");
        }
        System.out.println("--------------TDSC verify success-------------");
        return true;
    }
    public String trace(TDSCPublicParam tdscPublicParam, TDSCSignature tdscSignature) {
        return tabs.trace(tdscSignature.getSigma_ABS(),tabs.tabsRevocationKey,tdscPublicParam.getTabsPublicParam(),tabs.idTable);
    }

}
