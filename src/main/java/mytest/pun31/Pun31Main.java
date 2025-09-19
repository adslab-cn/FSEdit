package mytest.pun31;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.List;

public class Pun31Main {
    public static void main(String[] args) throws Exception {
//        String pairingParameterPath = "params/a_160_512.properties";
        String pairingParameterPath = "params/a.properties";//asymetric
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
//        ABEPun31 abePun31 = new ABEPun31();//symetric
        ABEPun31_asymmetric abePun31 = new ABEPun31_asymmetric();//asymetric
        Pun31MasterPublicKey mpk = abePun31.setup(pairing,4);//ϵͳ��ʼ��
        List<Element> msk = abePun31.getMsk();
        String[] attr = {"0","1","2"};
//        String[] attr = {"0","1"};
        Pun31UserPrivateKey sk= abePun31.keyGen(pairing,mpk,msk,attr);//��Կ����
        String policy = "0 and 1 and (2 or 3)";
        Element message = pairing.getGT().newRandomElement().getImmutable();

        long begin = System.currentTimeMillis();
        Pun31CipherText cipherText= abePun31.encrypt(pairing,mpk,policy,message);//����
        long end = System.currentTimeMillis();
        System.out.println("encrypt time: "+(end-begin));

        System.out.println("encrypt size: "+cipherText.toString().length());

        begin = System.currentTimeMillis();
        Element remessage = abePun31.decrypt(pairing,mpk,sk,cipherText);//����
        end = System.currentTimeMillis();
        System.out.println("decrypt time: "+(end-begin));
        begin = System.currentTimeMillis();
        Pun31UserPrivateKey punKey= abePun31.puncture(pairing,mpk,sk,cipherText);//��������
        end = System.currentTimeMillis();
        System.out.println("puncture time: "+(end-begin));

        //����
//        Element remessage = abePun31.decrypt(pairing,mpk,punKey,cipherText);
        if(remessage!=null){
            if(message.isEqual(remessage)){
                System.out.println("DECRYPT SUCCESS");
            }else {
                System.out.println("DECRYPT FAIL 0");
            }
        }else {
            System.out.println("DECRYPT FAIL 1");
        }
    }
}
