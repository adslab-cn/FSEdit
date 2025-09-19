package iuss.IUSS;

import basic.EQS.EQS;
import basic.EQS.EQSPublicParam;
import basic.EQS.EQSPublicSecretKey;
import basic.EQS.EQSSignature;
import basic.PairingUtils;
import com.alibaba.fastjson.JSONArray;
import com.alibaba.fastjson.JSONObject;
import iuss.vrs.EVeR;
import iuss.vrs.EVeRSignature;
import iuss.vrs.PKE;
import iuss.vrs.PKECipherText;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 *论文：2019,Efficient Invisible and Unlinkable Sanitizable Signatures
 */
public class EIUSS {
    EQS eqs;
    PKE pke;//方案1
    EVeR eVeR;//方案2
    public EIUSSPublicParam pp;

    public EIUSS(Pairing pairing) {
        pp = new EIUSSPublicParam();
        Element g = pairing.getG1().newRandomElement().getImmutable();
        pp.setG(g);
        eqs = new EQS();
        pke = new PKE(pairing);//方案1
        eVeR = new EVeR(pairing);//方案2
    }

       /**
     * 签名者密钥生成
     * @return 签名者公私钥
     */
    public EIUSSSignerKey kGens(Pairing pairing,Integer L) {
        pp.setL(L);
        Element p1 = pairing.getG2().newRandomElement().getImmutable();
        EQSPublicParam eqsPublicParam = eqs.bGGen( pairing,L, pp.getG(), p1);
        pp.setEqsPublicParam(eqsPublicParam);
        EQSPublicSecretKey eqsPublicSecretKey = eqs.keyGen(pairing,eqsPublicParam);
        List<Element> vrsKey = eVeR.gen(pairing);//方案2
        EIUSSSignerKey eiussSignerKey = new EIUSSSignerKey(eqsPublicSecretKey, vrsKey);
        return eiussSignerKey;
    }

    /**
     * 净化器密钥生成
     * @return 净化器公私钥
     */
    public EIUSSSanitizerKey kGenz(Pairing pairing) {
        List<Element> pkeKey = pke.elgamalGen(pairing);
        List<Element> vrsKey = eVeR.gen(pairing);//方案2
        EIUSSSanitizerKey eiussSanitizerKey = new EIUSSSanitizerKey(pkeKey, vrsKey);
        return eiussSanitizerKey;
    }

    /**
     * 消息生成签名
     * @param pp 系统公共参数
     * @param eiussSignerKey 签名者
     * @param eiussSanitizerKey 净化器
     * @param message 签名消息
     * @param am 允许修改的消息部分的下标
     * @return
     */
    public EIUSSSignature1 sign(Pairing pairing,EIUSSPublicParam pp, EIUSSSignerKey eiussSignerKey, EIUSSSanitizerKey eiussSanitizerKey,
                                List<byte[]> message, List<Integer> am,Map<String, Long> detailTime) {
        long begin = System.currentTimeMillis();
        ArrayList<Element> Xi = new ArrayList<Element>();//EQS加密消息
        ArrayList<Element> Yi = new ArrayList<Element>();
        ArrayList<Element> yi = new ArrayList<Element>();
        Element tempxi;
        Element tempyi;
        Element temp;
        for (int i = 0; i < pp.getL(); i++) {
            tempxi = pairing.getZr().newRandomElement().getImmutable();
            tempyi = pairing.getZr().newRandomElement().getImmutable();
            yi.add(tempyi);
            temp = pp.getG().powZn(tempxi).getImmutable();
            Xi.add(temp);
            Yi.add( temp.powZn(tempyi).getImmutable()) ;
        }
//        long end = System.currentTimeMillis();
//        System.out.println("eqs sign time 1：" + String.valueOf(end - begin) + "ms");
//        begin = System.currentTimeMillis();
        EQSSignature u = eqs.sign(pairing,pp.getEqsPublicParam(),Xi, eiussSignerKey.getEqsSecretKey());
        EQSSignature n = eqs.sign(pairing,pp.getEqsPublicParam(),Yi, eiussSignerKey.getEqsSecretKey());
        long end = System.currentTimeMillis();
        detailTime.put("eqsTime",(end-begin));
//        System.out.println("eqs sign time 2：" + String.valueOf(end - begin) + "ms");
        List<Element> sigma_i = new ArrayList<>();
        List<Element> zeta_i = new ArrayList<>();
        List<byte[]> zeTa_iByte = new ArrayList<>();
        begin = System.currentTimeMillis();
        for (int i = 0; i < pp.getL(); i++) {
            if (am.contains(i)) {
                zeta_i.add(yi.get(i));
            } else {
                zeta_i.add(pairing.getZr().newZeroElement().getImmutable());
            }
            byte[] bytei = String.valueOf(i).getBytes();
            byte[] bytem = message.get(i);
            byte[] im = new byte[bytei.length + bytem.length];
            System.arraycopy(bytei, 0, im, 0, bytei.length);
            System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
            Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G2);
            Element sigma = Hm.powZn(yi.get(i)).getImmutable();
            sigma_i.add(sigma);//需要使用加密hash函数H
            zeTa_iByte.add(sigma.toBytes());
        }
        end = System.currentTimeMillis();
        detailTime.put("blsTime",(end-begin));

//        System.out.println("eqs sign time3：" + String.valueOf(end - begin) + "ms");
        //pke加密
        begin = System.currentTimeMillis();
        JSONObject pkeMsg = new JSONObject();
        pkeMsg.put("adm",am);
        pkeMsg.put("zeta_i",zeTa_iByte);
        String pkeMsg1 = pkeMsg.toString();
        PKECipherText cipherPKE = pke.elgamalEncrypt(pairing,pkeMsg1.getBytes(),eiussSanitizerKey.getPkeKey().get(0));//pke加密BLS密钥
        end = System.currentTimeMillis();
        detailTime.put("pkeTime",(end-begin));
//        System.out.println("pke sign time：" + String.valueOf(end - begin) + "ms");
        EIUSSSignature eiussSignature = new EIUSSSignature();
        eiussSignature.setU(u);
        eiussSignature.setN(n);
        eiussSignature.setXi(Xi);
        eiussSignature.setYi(Yi);
        eiussSignature.setSigma_i(sigma_i);
        eiussSignature.setZeta_i(zeta_i);
        eiussSignature.setCipherPKE(cipherPKE);
        EVeRSignature eVeRSignature = null;//方案2
        try {
            begin = System.currentTimeMillis();
            TempMessage tempMessage = new TempMessage();
            tempMessage.setSignerEQSpk(eiussSignerKey.getEqsPublicKey());
            tempMessage.setSignerVRSpk(eiussSignerKey.getVrsKey().get(0));
            tempMessage.setSanitizerPKEpk(eiussSanitizerKey.getPkeKey().get(0));
            tempMessage.setSanitizerVRSpk(eiussSanitizerKey.getVrsKey().get(0));
            tempMessage.setMessage(message);
            tempMessage.setEiussSignature(eiussSignature);
            byte[] eVeRMsg = PairingUtils.SerCipherParameter(tempMessage);
            List<Element> L = new ArrayList<Element>(Arrays.asList(eiussSignerKey.getVrsKey().get(0), eiussSanitizerKey.getVrsKey().get(0)));
            eVeRSignature = eVeR.sign(pairing,L, eVeRMsg, eiussSignerKey.getVrsKey().get(1), 0);
            end = System.currentTimeMillis();
            detailTime.put("vrsTime",(end-begin));
//            System.out.println("vrs sign time：" + String.valueOf(end - begin) + "ms");
        } catch (Exception e) {
            e.printStackTrace();
        }
        eiussSignature.setMessage(message);
        EIUSSSignature1 eiussSignature1 = new EIUSSSignature1(eiussSignature, eVeRSignature);
        return eiussSignature1;
    }

    /**
     * 修改消息，生成新签名
     * @param pp
     * @param eiussSignerKey
     * @param eiussSanitizerKey
     * @param eiussSignature1
     * @param message
     * @param dm 进行修改的消息下标
     * @return
     */
    public EIUSSSignature1 san(Pairing pairing,EIUSSPublicParam pp, EIUSSSignerKey eiussSignerKey, EIUSSSanitizerKey eiussSanitizerKey,
                               EIUSSSignature1 eiussSignature1, List<byte[]> message, List<Integer> dm,Map<String, Long> detailTime) {
        EIUSSSignature eiussSignature = eiussSignature1.getEiussSignature();
        //首先判断dm是否属于am
        long begin = System.currentTimeMillis();
        String pkemsg = new String(pke.elgamalDecrypt(eiussSignature.getCipherPKE(),eiussSanitizerKey.getPkeKey().get(1)));
        List<Integer> am = JSONArray.parseArray(JSONObject.parseObject(pkemsg).get("adm").toString()).toJavaList(Integer.class);
        long end = System.currentTimeMillis();
        detailTime.put("pkeDecTime",(end-begin));
//        System.out.println("pke decrypt time：" + String.valueOf(end - begin) + "ms");
        //EQS修改
        begin = System.currentTimeMillis();
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element rs = r.mulZn(s).getImmutable();
        EQSSignature uChg = eqs.chgRep(pairing,pp.getEqsPublicParam(),eiussSignature.getU(), r, eiussSignerKey.getEqsPublicKey());
        EQSSignature nChg = eqs.chgRep(pairing,pp.getEqsPublicParam(),eiussSignature.getN(), rs, eiussSignerKey.getEqsPublicKey());
        ArrayList<Element> Xi = uChg.getM();
        ArrayList<Element> Yi = nChg.getM();
        end = System.currentTimeMillis();
        detailTime.put("eqsChgTime",(end-begin));
        begin = System.currentTimeMillis();
        List<Element> sigma_iChg = eiussSignature.getSigma_i();
        List<Element> zeTa_iChg = eiussSignature.getZeta_i();
        List<byte[]> zeTa_iChgByte = new ArrayList<>();
        for (int i = 0; i < pp.getL(); i++) {
            zeTa_iChg.set(i,zeTa_iChg.get(i).mul(s).getImmutable());
            zeTa_iChgByte.add(zeTa_iChg.get(i).toBytes());
            if (am.contains(i)) {
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = message.get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G2);
                sigma_iChg.set(i, Hm.powZn(zeTa_iChg.get(i)).getImmutable());
            } else {
                sigma_iChg.set(i, sigma_iChg.get(i).powZn(s).getImmutable());
            }
//            Boolean bi = curveParams.pairing(eiussSignatureSan.Xi.get(i).duplicate().powZn(r), eiussSignatureSan.σi.get(i))
//                    .isEqual(curveParams.pairing(eiussSignatureSan.Yi.get(i).duplicate().powZn(rs), Hm));
//            System.out.println("bi: " +i+" "+ bi);
        }
        end = System.currentTimeMillis();
        detailTime.put("blsChgTime",(end-begin));
//        System.out.println("eqs san time 1：" + String.valueOf(end - begin) + "ms");

        //pke重新加密
        begin = System.currentTimeMillis();
        JSONObject pkeMsg = new JSONObject();
        pkeMsg.put("adm",am);
        pkeMsg.put("zeta_i",zeTa_iChgByte);
        String pkeMsg1 = pkeMsg.toString();
        PKECipherText cipherPKEChg = pke.elgamalEncrypt(pairing,pkeMsg1.getBytes(),eiussSanitizerKey.getPkeKey().get(0));//pke加密BLS密钥
        end = System.currentTimeMillis();
        detailTime.put("pkeChgTime",(end-begin));
//        System.out.println("pke san time 2：" + String.valueOf(end - begin) + "ms");
        //环签名重新签名

        EIUSSSignature eiussSignatureSan = new EIUSSSignature();
        eiussSignatureSan.setU(uChg);
        eiussSignatureSan.setN(nChg);
        eiussSignatureSan.setXi(Xi);
        eiussSignatureSan.setYi(Yi);
        eiussSignatureSan.setSigma_i(sigma_iChg);
        eiussSignatureSan.setZeta_i(zeTa_iChg);
        eiussSignatureSan.setCipherPKE(cipherPKEChg);
        EVeRSignature eVeRSignatureSan = null;//方案2
        try {
            begin = System.currentTimeMillis();
            TempMessage tempMessage = new TempMessage();
            tempMessage.setSignerEQSpk(eiussSignerKey.getEqsPublicKey());
            tempMessage.setSignerVRSpk(eiussSignerKey.getVrsKey().get(0));
            tempMessage.setSanitizerPKEpk(eiussSanitizerKey.getPkeKey().get(0));
            tempMessage.setSanitizerVRSpk(eiussSanitizerKey.getVrsKey().get(0));
            tempMessage.setMessage(message);
            tempMessage.setEiussSignature(eiussSignatureSan);
            byte[] eVeRMsg = PairingUtils.SerCipherParameter(tempMessage);
            List<Element> L = new ArrayList<>(Arrays.asList(eiussSignerKey.getVrsKey().get(0), eiussSanitizerKey.getVrsKey().get(0)));
            eVeRSignatureSan = eVeR.sign(pairing,L, eVeRMsg, eiussSanitizerKey.getVrsKey().get(1), 1);//净化器私钥签名
            end = System.currentTimeMillis();
            detailTime.put("vrsChgTime",(end-begin));
//            System.out.println("vrs san time 3：" + String.valueOf(end - begin) + "ms");
        } catch (Exception e) {
            e.printStackTrace();
        }
        eiussSignatureSan.setMessage(message);
        EIUSSSignature1 eiussSignatureSan1 = new EIUSSSignature1(eiussSignatureSan, eVeRSignatureSan);
        return eiussSignatureSan1;
    }

    /**
     * 验证签名
     */
    public Boolean verify(Pairing pairing,EIUSSPublicParam pp, EIUSSSignerKey eiussSignerKey, EIUSSSanitizerKey eiussSanitizerKey,
                          EIUSSSignature1 eiussSignature1, List<byte[]> message,Map<String, Long> detailTime) {
        EIUSSSignature eiussSignature = eiussSignature1.getEiussSignature();
        //EQS验证
        long begin = System.currentTimeMillis();
        Boolean b1 = eqs.verify(pairing,pp.getEqsPublicParam(),eiussSignature.getU(), eiussSignerKey.getEqsPublicKey());
        Boolean b2 = eqs.verify(pairing,pp.getEqsPublicParam(),eiussSignature.getN(), eiussSignerKey.getEqsPublicKey());
        long end = System.currentTimeMillis();
        detailTime.put("eqsVerifyTime",(end-begin));
//        System.out.println("eqs verify time 1：" + String.valueOf(end - begin) + "ms");
        //配对验证
        begin = System.currentTimeMillis();
        Boolean bi = true;
        List<byte[]> m = eiussSignature.getMessage();
        for (int i = 0; i < pp.getL(); i++) {
            if (bi) {
                byte[] bytei = String.valueOf(i).getBytes();
                byte[] bytem = message.get(i);
                byte[] im = new byte[bytei.length + bytem.length];
                System.arraycopy(bytei, 0, im, 0, bytei.length);
                System.arraycopy(bytem, 0, im, bytei.length, bytem.length);
                Element Hm = PairingUtils.MapByteArrayToGroup(pairing, im, PairingUtils.PairingGroupType.G2);
                bi = pairing.pairing(eiussSignature.getXi().get(i), eiussSignature.getSigma_i().get(i))
                        .isEqual(pairing.pairing(eiussSignature.getYi().get(i), Hm));
                if (!bi) {
                    break;
                }
            }
        }
        end = System.currentTimeMillis();
        detailTime.put("blsVerifyTime",(end-begin));
//        System.out.println("eqs verify time 2：" + String.valueOf(end - begin) + "ms");
        String t = "";//方案2验证
        begin = System.currentTimeMillis();
        byte[] eVeRMsg = null;
        try {
            TempMessage tempMessage = new TempMessage();
            tempMessage.setSignerEQSpk(eiussSignerKey.getEqsPublicKey());
            tempMessage.setSignerVRSpk(eiussSignerKey.getVrsKey().get(0));
            tempMessage.setSanitizerPKEpk(eiussSanitizerKey.getPkeKey().get(0));
            tempMessage.setSanitizerVRSpk(eiussSanitizerKey.getVrsKey().get(0));
            tempMessage.setMessage(message);
            tempMessage.setEiussSignature(eiussSignature);
            eVeRMsg = PairingUtils.SerCipherParameter(tempMessage);
        } catch (Exception e) {
            e.printStackTrace();
        }
        List<Element> L = new ArrayList<>(Arrays.asList(eiussSignerKey.getVrsKey().get(0), eiussSanitizerKey.getVrsKey().get(0)));
        boolean b3 = eVeR.ver(pairing,L, eVeRMsg, eiussSignature1.getEVeRSignature()) == 1 ? true : false;
        end = System.currentTimeMillis();
        detailTime.put("vrsVerifyTime",(end-begin));
//        System.out.println("vrs verify time3：" + String.valueOf(end - begin) + "ms");
        if (b1 && b2 && bi && b3) {
//            System.out.println("-------------------eiuss verify success--------------------");
            return true;
        } else {
            System.out.println("eiuss verify fail");
            return false;
        }
    }

    public EVeRSignature prove(Pairing pairing,EIUSSPublicParam pp, EIUSSSignerKey eiussSignerKey, EIUSSSanitizerKey eiussSanitizerKey,
                               EIUSSSignature1 eiussSignature1, List<byte[]> message) {
        byte[] eVeRMsg = null;//方案2
        try {

            TempMessage tempMessage = new TempMessage();
            tempMessage.setSignerEQSpk(eiussSignerKey.getEqsPublicKey());
            tempMessage.setSignerVRSpk(eiussSignerKey.getVrsKey().get(0));
            tempMessage.setSanitizerPKEpk(eiussSanitizerKey.getPkeKey().get(0));
            tempMessage.setSanitizerVRSpk(eiussSanitizerKey.getVrsKey().get(0));
            tempMessage.setMessage(message);
            tempMessage.setEiussSignature(eiussSignature1.getEiussSignature());
            eVeRMsg = PairingUtils.SerCipherParameter(tempMessage);
        } catch (Exception e) {
            e.printStackTrace();
        }
        List<Element> L = new ArrayList<>(Arrays.asList(eiussSignerKey.getVrsKey().get(0), eiussSanitizerKey.getVrsKey().get(0)));
        EVeRSignature pi = eVeR.proof(pairing,L, eVeRMsg, eiussSignature1.getEVeRSignature(), eiussSignerKey.getVrsKey().get(0), eiussSignerKey.getVrsKey().get(1));
        return pi;
    }

    public int judge(Pairing pairing,EIUSSPublicParam pp, EIUSSSignerKey eiussSignerKey, EIUSSSanitizerKey eiussSanitizerKey,
                     EIUSSSignature1 eiussSignature1, List<byte[]> message, EVeRSignature pi) {
        byte[] eVeRMsg = null;//方案2
        try {
            TempMessage tempMessage = new TempMessage();
            tempMessage.setSignerEQSpk(eiussSignerKey.getEqsPublicKey());
            tempMessage.setSignerVRSpk(eiussSignerKey.getVrsKey().get(0));
            tempMessage.setSanitizerPKEpk(eiussSanitizerKey.getPkeKey().get(0));
            tempMessage.setSanitizerVRSpk(eiussSanitizerKey.getVrsKey().get(0));
            tempMessage.setMessage(message);
            tempMessage.setEiussSignature(eiussSignature1.getEiussSignature());
            eVeRMsg = PairingUtils.SerCipherParameter(tempMessage);
        } catch (Exception e) {
            e.printStackTrace();
        }
        List<Element> L = new ArrayList<>(Arrays.asList(eiussSignerKey.getVrsKey().get(0), eiussSanitizerKey.getVrsKey().get(0)));
        int res = eVeR.judge(pairing,L, eVeRMsg, eiussSignature1.getEVeRSignature(), eiussSignerKey.getVrsKey().get(0), pi);
        if (res == 1) {
            System.out.println("judge为：signer");
        } else {
            System.out.println("judge为：sanitizer");
        }
        return res;//1是签名者，0是净化器
    }

    public void extAdm() {

    }
}
