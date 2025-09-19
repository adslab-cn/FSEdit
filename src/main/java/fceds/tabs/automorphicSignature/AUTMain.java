package fceds.tabs.automorphicSignature;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

public class AUTMain {
    public static void main(String[] args) throws Exception {
//        Pairing curveParams = PairingFactory.getPairing("a.properties");
        Pairing curveParams = PairingFactory.getPairing("params/a_160_512.properties");
        Field G1 = curveParams.getG1();//群G
        Field G2 = curveParams.getG2();
        Field GT = curveParams.getGT();//群GT
        Field Zr = curveParams.getZr();//选随机数
        AUT aut = new AUT();
        AUTPublicParam autPublicParam = aut.setup(curveParams);
        AUTPublicSecretKey autPublicSecretKey1 = aut.keyGen(curveParams,autPublicParam);
        String message1 = "hello world";
        Element msg1 = curveParams.getG1().newRandomElement().getImmutable();
        AUTSignature autSignature1 = aut.sign(curveParams,autPublicParam,msg1,autPublicSecretKey1.getAutSecretKey());
        aut.verify(curveParams,autPublicParam,msg1,autSignature1,autPublicSecretKey1.getAutPublicKey());

        AUTPublicSecretKey autPublicSecretKey2 = aut.keyGen(curveParams,autPublicParam);
        String message2 = "good";
        Element msg2 = curveParams.getG1().newRandomElement().getImmutable();
        AUTSignature autSignature2 = aut.sign(curveParams,autPublicParam,msg2,autPublicSecretKey2.getAutSecretKey());
        aut.verify(curveParams,autPublicParam,msg2,autSignature2,autPublicSecretKey2.getAutPublicKey());
    }

}
