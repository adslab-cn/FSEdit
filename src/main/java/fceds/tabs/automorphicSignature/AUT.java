package fceds.tabs.automorphicSignature;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public class AUT {
//    private Pairing curveParams;
//    public AUTPublicParam autPublicParam;//公共参数

    public AUTPublicParam setup(Pairing pairing) {
//        this.curveParams = pairing;
        AUTPublicParam autPublicParam = new AUTPublicParam();
        Element G = pairing.getG1().newRandomElement().getImmutable();
        Element H = pairing.getG2().newRandomElement().getImmutable();
        Element F = pairing.getG1().newRandomElement().getImmutable();
        Element K = pairing.getG1().newRandomElement().getImmutable();
        Element T = pairing.getG1().newRandomElement().getImmutable();

        autPublicParam.setG(G);
        autPublicParam.setH(H);
        autPublicParam.setF(F);
        autPublicParam.setK(K);
        autPublicParam.setT(T);
//        this.autPublicParam = autPublicParam;
        return autPublicParam;
    }

    /**
     * 自同构签名生成算法
     * @return 公钥和私钥
     */
    public AUTPublicSecretKey keyGen(Pairing pairing,AUTPublicParam autPublicParam){
        //私钥
        AUTSecretKey autSecretKey = new AUTSecretKey();
        Element x = pairing.getZr().newRandomElement().getImmutable();
        autSecretKey.setSk(x);
        //公钥
        AUTPublicKey autPublicKey = new AUTPublicKey();
        Element Gx = autPublicParam.getG().powZn(x).getImmutable();
        Element Hx = autPublicParam.getH().powZn(x).getImmutable();
        autPublicKey.setGx(Gx);
        autPublicKey.setHx(Hx);
        AUTPublicSecretKey autPublicSecretKey = new AUTPublicSecretKey();
        autPublicSecretKey.setAutPublicKey(autPublicKey);
        autPublicSecretKey.setAutSecretKey(autSecretKey);
        return autPublicSecretKey;
    }

    /**
     * 自同构签名签名算法
     * @param message 消息
     * @param autSecretKey 自同构私钥
     * @return 签名
     * @throws NoSuchAlgorithmException
     */
    public AUTSignature sign(Pairing pairing,AUTPublicParam autPublicParam,Element message,AUTSecretKey autSecretKey)throws NoSuchAlgorithmException{
        AUTMessageDH autMessageDH = changeMessageDH(pairing,autPublicParam,message);
        Element c = pairing.getZr().newRandomElement().getImmutable();
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element A = autPublicParam.getK().mul(autPublicParam.getT().powZn(r.duplicate()).mul(autMessageDH.getM())).powZn(autSecretKey.getSk().add(c.duplicate()).invert()).getImmutable();
        Element C = autPublicParam.getF().powZn(c).getImmutable();
        Element D = autPublicParam.getH().powZn(c).getImmutable();
        Element R = autPublicParam.getG().powZn(r).getImmutable();
        Element S = autPublicParam.getH().powZn(r).getImmutable();

        AUTSignature autSignature = new AUTSignature(A,C,D,R,S);
        return autSignature;
    }

    /**
     * 自同构签名验证算法
     * @param message 消息
     * @param autSignature 签名
     * @param autPublicKey 公钥
     * @return 成功为true，失败为false
     */
    public Boolean verify(Pairing pairing,AUTPublicParam autPublicParam,Element message,AUTSignature autSignature,AUTPublicKey autPublicKey){
        AUTMessageDH autMessageDH = changeMessageDH(pairing,autPublicParam,message);
        Element e_C_H = pairing.pairing(autSignature.getC(), autPublicParam.getH()).getImmutable();
        Element e_F_D = pairing.pairing(autPublicParam.getF(), autSignature.getD()).getImmutable();
        boolean res1 = e_C_H.isEqual(e_F_D);
        if(!res1){
            System.out.println("自同构签名验证1失败");
            return false;
        }
        Element e_R_H = pairing.pairing(autSignature.getR(), autPublicParam.getH()).getImmutable();
        Element e_G_S = pairing.pairing(autPublicParam.getG(), autSignature.getS()).getImmutable();
        boolean res2 = e_R_H.isEqual(e_G_S);
        if(!res2){
            System.out.println("自同构签名验证2失败");
            return false;
        }
        Element e_A_YD = pairing.pairing(autSignature.getA(), autSignature.getD().mul(autPublicKey.getHx())).getImmutable();
        Element e_KM_H = pairing.pairing(autPublicParam.getK().mul(autMessageDH.getM()), autPublicParam.getH()).getImmutable();
        Element e_T_S = pairing.pairing(autPublicParam.getT(), autSignature.getS()).getImmutable();
        boolean res3 = e_A_YD.isEqual(e_KM_H.duplicate().mul(e_T_S));
        if(!res3){
            System.out.println("自同构签名验证3失败");
            return false;
        }
//        System.out.println("aut signature verify success");
        return true;
    }

    /**
     * 将字符串消息转换成自同构签名中的签名消息
     * @param message
     * @return 签名消息
     */
    public AUTMessageDH  changeMessageDH(Pairing pairing,AUTPublicParam autPublicParam,Element message){
        Element hashed = pairing.getZr().newElementFromBytes(message.toBytes()).getImmutable();//用不用hash都行
        Element M = autPublicParam.getG().powZn(hashed).getImmutable();
        Element N = autPublicParam.getH().powZn(hashed).getImmutable();
        AUTMessageDH autMessageDH = new AUTMessageDH();
        autMessageDH.setM(M);
        autMessageDH.setN(N);
        return autMessageDH;
    }
    private static void elementFromString(Element h, String s)
            throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        byte[] digest = md.digest(s.getBytes());
        h.setFromHash(digest, 0, digest.length);
    }

}
