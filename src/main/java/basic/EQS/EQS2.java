package basic.EQS;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.ArrayList;

public class EQS2 {
//    private Pairing curveParams;
//    Integer L;
//    public EQSSecretKey eqsSecretKey;//公钥
//    public EQSPublicKey eqsPubKey;//私钥
//    public EQSPublicParam eqsPublicParam;//公共参数
//
//    public EQSPublicParam bGGen(Integer L, Pairing curveParams, Field G1, Field G2, Field GT, Field Zr, Element P, Element P1) {
//        this.L = L;
//        this.curveParams = curveParams;
//        EQSPublicParam eqsPublicParam = new EQSPublicParam();
//        eqsPublicParam.G1 = G1;//群G
//        eqsPublicParam.G2 = G2;
//        eqsPublicParam.GT = GT;
//        eqsPublicParam.Zr = Zr;//选随机数
//
//        eqsPublicParam.P = P;//P是G1中元素
//        eqsPublicParam.P1 = P1;//P'是G2中元素
//        this.eqsPublicParam = eqsPublicParam;
//        return eqsPublicParam;
//    }
//
//    /**
//     * 等价类签名密钥生成
//     * @return 公钥和私钥
//     */
//    public EQSPublicSecretKey keyGen() {
//        eqsSecretKey = new EQSSecretKey();
//        eqsSecretKey.x = eqsPublicParam.Zr.newRandomElement();
//        eqsSecretKey.xi = new ArrayList<>();
//        for (int i = 0; i < L; i++) {
//            eqsSecretKey.xi.add(eqsPublicParam.Zr.newRandomElement());
//        }
//        eqsPubKey = new EQSPublicKey();
//        eqsPubKey.X = eqsPublicParam.P1.duplicate().mulZn(eqsSecretKey.x);
//        eqsPubKey.Xi = new ArrayList<>();
//        for (int i = 0; i < L; i++) {
//            eqsPubKey.Xi.add(eqsPubKey.X.duplicate().mulZn(eqsSecretKey.xi.get(i)));
//        }
//        EQSPublicSecretKey eqsPublicSecretKey = new EQSPublicSecretKey();
//        eqsPublicSecretKey.eqsPublicKey = eqsPubKey;
//        eqsPublicSecretKey.eqsSecretKey = eqsSecretKey;
//        return eqsPublicSecretKey;
//    }
//
//    /**
//     * 等价类签名生成算法
//     * @param M 消息
//     * @param eqsSecretKey 签名私钥
//     * @return 返回签名
//     */
//    public EQSSignature sign(ArrayList<Element> M, EQSSecretKey eqsSecretKey) {
////        long begin=System.currentTimeMillis();
//        EQSSignature eqsSignature = new EQSSignature();
//        Element y = eqsPublicParam.Zr.newRandomElement();
//        Element Z = eqsPublicParam.G1.newZeroElement();
//        for (int i = 0; i < L; i++) {
//            Z.add(M.get(i).duplicate().mulZn(eqsSecretKey.xi.get(i).duplicate()));
//        }
//        eqsSignature.Z1 = Z.duplicate().mulZn(eqsSecretKey.x.duplicate());
//        eqsSignature.Z2 = Z.duplicate().mulZn(y);
//        eqsSignature.Y = eqsPublicParam.P.duplicate().mulZn(y);
//        eqsSignature.Y1 = eqsPublicParam.P1.duplicate().mulZn(y);
//        eqsSignature.M = M;
////        long end=System.currentTimeMillis();
////        System.out.println("自同构签名运行时间："+String.valueOf(end-begin)+"ms");
//        return eqsSignature;
//    }
//
//    /**
//     * 更改签名
//     * @param eqsSignature 签名
//     * @param eqsPubKey 验证公钥
//     * @param p 改变标量
//     * @return 返回改变后的签名
//     */
//    public EQSSignature chgRep(EQSSignature eqsSignature, Element p, EQSPublicKey eqsPubKey) {
////        long begin=System.currentTimeMillis();
//        EQSSignature chSignature = new EQSSignature();
//        Element y1 = eqsPublicParam.Zr.newRandomElement();
//        chSignature.Z1 = eqsSignature.Z1.duplicate().mulZn(p);
//        chSignature.Z2 = eqsSignature.Z2.duplicate().mulZn(y1.duplicate().mul(p));
//        chSignature.Y = eqsSignature.Y.duplicate().mulZn(y1);
//        chSignature.Y1 = eqsSignature.Y1.duplicate().mulZn(y1);
//        chSignature.M = new ArrayList<>();
//        for (int i = 0; i < L; i++) {
//            chSignature.M.add(eqsSignature.M.get(i).duplicate().mulZn(p));
//        }
////        long end=System.currentTimeMillis();
////        System.out.println("自同构签名更改时间："+String.valueOf(end-begin)+"ms");
//        return chSignature;
//    }
//
//    /**
//     * 验证签名
//     * @param eqsSignature 签名
//     * @param eqsPubKey    验证公钥
//     * @return 成功为true,失败为false
//     */
//    public Boolean verify(EQSSignature eqsSignature, EQSPublicKey eqsPubKey) {
////        long begin=System.currentTimeMillis();
//        Element e_Mi_Xi = eqsPublicParam.GT.newOneElement();
//        Element e_Z1_P1 = curveParams.pairing(eqsSignature.Z1, eqsPublicParam.P1);
//        for (int i = 0; i < L; i++) {
//            e_Mi_Xi.mul(curveParams.pairing(eqsSignature.M.get(i), eqsPubKey.Xi.get(i)));
//        }
//        Element e_Z1_Y1 = curveParams.pairing(eqsSignature.Z1, eqsSignature.Y1);
//        Element e_Z2_X = curveParams.pairing(eqsSignature.Z2, eqsPubKey.X);
//        Element e_P_Y1 = curveParams.pairing(eqsPublicParam.P, eqsSignature.Y1);
//        Element e_Y_P1 = curveParams.pairing(eqsSignature.Y, eqsPublicParam.P1);
//        if (!e_Mi_Xi.isEqual(e_Z1_P1)) {
//            System.out.println("EQS验证错误1");
//            return false;
//        } else if (!e_Z1_Y1.isEqual(e_Z2_X)) {
//            System.out.println("EQS验证错误2");
//            return false;
//        } else if (!e_P_Y1.isEqual(e_Y_P1)) {
//            System.out.println("EQS验证错误3");
//            return false;
//        }
////        long end=System.currentTimeMillis();
////        System.out.println("签名验证时间："+String.valueOf(end-begin)+"ms");
//        return true;
//    }
//
//    /**
//     * 生成消息
//     * @return 消息
//     */
//    public ArrayList<Element> getMessage() {
//        ArrayList<Element> M = new ArrayList<>();
//        for (int i = 0; i < L; i++) {
//            M.add(eqsPublicParam.G1.newRandomElement());
//        }
//        return M;
//    }

}
