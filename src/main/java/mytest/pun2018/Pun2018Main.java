package mytest.pun2018;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

public class Pun2018Main {
    public static void main(String[] args) throws Exception {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        Element E3 = pairing.getZr().newElement(1).getImmutable();
        Element E2 = pairing.getZr().newElement(3);
        E3 = E3.duplicate().mul(E2);
        Integer attrNum = 20;//������������11�ͻ�ABE���ܴ��󣬲�֪��ԭ��
        String[] attributeSets = new String[attrNum];
        String accessPolicy = "";
        for (int j = 0; j < attrNum - 1; j++) {
            attributeSets[j] = String.valueOf(j);
            accessPolicy += attributeSets[j] + " and ";
        }
        attributeSets[attrNum - 1] = String.valueOf(attrNum - 1);
        accessPolicy += attributeSets[attrNum - 1];
        ABEPun2018 abePun = new ABEPun2018();
        Element[] d = new Element[attrNum+1];
        for (int i = 0; i < d.length; i++) {
            d[i] = pairing.getZr().newElement(i).getImmutable();
        }
//       String[] attributeSets = {"0","1","2","4",};
//        String accessPolicy ="0 and 1 and (2 or 3)";
//        String accessPolicy ="0 and 1 and (2 or 3) and 4";
//        int nMax = 20;
        Pun2018PublicKey publicKey = abePun.setUp(pairing, attributeSets.length, attributeSets);//��ʼ��0
        Element message = pairing.getGT().newRandomElement();
        Element[] tags = new Element[attrNum];
        for (int i = 0; i < tags.length; i++) {
            tags[i] = pairing.getZr().newElement(110 + i).getImmutable();
        }
        Pun2018CipherText punCipherText = abePun.encrypt(pairing, publicKey, accessPolicy, message, tags);//����
        Pun2018UserKey userKey = abePun.keyGen(pairing, publicKey, abePun.msk, attributeSets);//��Կ����
        Element tag = pairing.getZr().newElement(2);
        Element deMsg = abePun.decrypt(pairing, publicKey, punCipherText, userKey, tags, tag, message);//����
//        if (message.isEqual(deMsg)) {
//            System.out.println("success");
//        } else {
//            System.out.println("fail");
//        }

//        Element punTag = pairing.getZr().newElement(110);
//        Map<String, Pun2018PunctureKey> punkey = abePun.puncture(pairing, publicKey, userKey.getPunctureKey(), tag);//������Կ,����tag��Ҫ��d�����
//        Pun2018UserKey punKey = userKey;
//        punKey.setPunctureKey(punkey);
//        Element deMsg1 = abePun.decrypt(pairing, publicKey, punCipherText, punKey, tags, tag, message);

    }
}
