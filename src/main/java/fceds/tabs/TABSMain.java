package fceds.tabs;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.security.NoSuchAlgorithmException;

public class TABSMain {
    public static void main(String[] args)throws NoSuchAlgorithmException {
        Pairing curveParams = PairingFactory.getPairing("a.properties");
//        Boolean RR1=curveParams1.isSymmetric();//FALSE
//        Pairing curveParams = PairingFactory.getPairing("params/a_160_512.properties");
//        Boolean RR=curveParams.isSymmetric();//TRUE
        Field G1 = curveParams.getG1();//群G
        Field G2 = curveParams.getG2();
        Field GT = curveParams.getGT();//群GT
        Field Zr = curveParams.getZr();//选随机数
        String[] policy = {"1","3","5","7","9"};
        String[] userAttr = {"1","2","3","7"};
        TABS tabs = new TABS();
        Element g = G1.newRandomElement().getImmutable();
        Element h = G2.newRandomElement().getImmutable();
        Element s = Zr.newRandomElement().getImmutable();
        TABSPublicParam publicParam = tabs.setup(curveParams,g,h,s);
        String id ="1hao";
        TABSSecretKey tabsSecretKey1 =tabs.keyGen(curveParams,publicParam,id,userAttr);
        String message1 = "hello world";
        TABSSignature tbsSignature1 = tabs.sign(curveParams,publicParam,message1,tabsSecretKey1,3,policy);
        tabs.verify(curveParams,publicParam,tbsSignature1,message1,3,policy,tabsSecretKey1);

        TABSSecretKey tabsSecretKey2 =tabs.keyGen(curveParams,publicParam,"2hao",userAttr);
        String message2 = "good";
        TABSSignature tbsSignature2 = tabs.sign(curveParams,publicParam,message2,tabsSecretKey2,3,policy);
        tabs.verify(curveParams,publicParam,tbsSignature2,message2,3,policy,tabsSecretKey2);
    }
}
