package basic.EQS;

import basic.PairParameterUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.ArrayList;

public class EQSMain {

    public static void main(String[] args) throws Exception {
        test();
//        test_G2Message();
    }



    public static  void test(){
//        String pairingParameterPath ="pra.properties";
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        EQS eqs = new EQS();
//        EQSPublicParam eqsPublicParam = eqs.bGGen(pairing,10);//设置系统参数
        EQSPublicParam eqsPublicParam = eqs.bGGen(pairing,10,pairing.getG1().newRandomElement().getImmutable(),pairing.getG2().newRandomElement().getImmutable());//设置系统参数
        EQSPublicSecretKey eqsPublicSecretKey = eqs.keyGen(pairing,eqsPublicParam);//生成签名公私钥
        ArrayList<Element> M1 = eqs.getMessage(pairing,eqsPublicParam);//明文
        EQSSignature eqsSignature1 = eqs.sign(pairing,eqsPublicParam,M1,eqsPublicSecretKey.getEqsSecretKey());
        Boolean re1 = eqs.verify(pairing,eqsPublicParam,eqsSignature1,eqsPublicSecretKey.getEqsPublicKey());
        if(re1){
            System.out.println("1 eqs verify success");
        }
        Element p = pairing.getZr().newRandomElement().getImmutable();//消息更改参数
        EQSSignature chgRepEqsSignature1 = eqs.chgRep(pairing,eqsPublicParam,eqsSignature1,p,eqsPublicSecretKey.getEqsPublicKey());
        Boolean re11 = eqs.verify(pairing,eqsPublicParam,chgRepEqsSignature1,eqsPublicSecretKey.getEqsPublicKey());
        if(re11){
            System.out.println("1 change eqs verify success");
        }

        Element p2 = pairing.getZr().newRandomElement().getImmutable();//消息更改参数
        EQSSignature chgRepEqsSignature2 = eqs.chgRep(pairing,eqsPublicParam,chgRepEqsSignature1,p2,eqsPublicSecretKey.getEqsPublicKey());
        Boolean re22 = eqs.verify(pairing,eqsPublicParam,chgRepEqsSignature2,eqsPublicSecretKey.getEqsPublicKey());
        if(re22){
            System.out.println("2 change eqs verify success");
        }
    }
    public static  void test_G2Message(){
//        String pairingParameterPath ="a.properties";
//        String pairingParameterPath = "params/a_160_512.properties";
        String pairingParameterPath = "d_param";
        Pairing pairing = PairParameterUtils.getPairingFromString(pairingParameterPath);
        EQS_G2Message_Mul eqs = new EQS_G2Message_Mul();
        EQSPublicParam eqsPublicParam = eqs.bGGen(pairing,10,
                pairing.getG2().newRandomElement().getImmutable(),
                pairing.getG1().newRandomElement().getImmutable());//设置系统参数
        EQSPublicSecretKey eqsPublicSecretKey = eqs.keyGen(pairing,eqsPublicParam);//生成签名公私钥
        ArrayList<Element> M1 = eqs.getMessage(pairing,eqsPublicParam);//明文
        EQSSignature eqsSignature1 = eqs.sign(pairing,eqsPublicParam,M1,eqsPublicSecretKey.getEqsSecretKey());
        Boolean re1 = eqs.verify(pairing,eqsPublicParam,eqsSignature1,eqsPublicSecretKey.getEqsPublicKey());
        if(re1){
            System.out.println("1 eqs verify success");
        }
        Element p = pairing.getZr().newRandomElement().getImmutable();//消息更改参数
        EQSSignature chgRepEqsSignature1 = eqs.chgRep(pairing,eqsPublicParam,eqsSignature1,p,eqsPublicSecretKey.getEqsPublicKey());
        Boolean re11 = eqs.verify(pairing,eqsPublicParam,chgRepEqsSignature1,eqsPublicSecretKey.getEqsPublicKey());
        if(re11){
            System.out.println("1 change eqs verify success");
        }

        Element p2 = pairing.getZr().newRandomElement().getImmutable();//消息更改参数
        EQSSignature chgRepEqsSignature2 = eqs.chgRep(pairing,eqsPublicParam,chgRepEqsSignature1,p2,eqsPublicSecretKey.getEqsPublicKey());
        Boolean re22 = eqs.verify(pairing,eqsPublicParam,chgRepEqsSignature2,eqsPublicSecretKey.getEqsPublicKey());
        if(re22){
            System.out.println("2 change eqs verify success");
        }
    }
}
