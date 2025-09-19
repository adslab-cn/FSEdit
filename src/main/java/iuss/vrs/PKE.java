package iuss.vrs;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import fceds.CPABE.AESCoder;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

public class PKE {
    private Pairing curveParams;
    Element g;

    public PKE(Pairing curveParams) {
        this.curveParams = curveParams;
        this.g = curveParams.getG1().newRandomElement().getImmutable();
    }

    public List<Element> elgamalGen(Pairing pairing) {
        Element sk = pairing.getZr().newRandomElement().getImmutable();
        Element pk = g.powZn(sk).getImmutable();
        return new ArrayList<>(Arrays.asList(pk, sk));
    }

    public PKECipherText elgamalEncrypt(Pairing pairing,byte[] message, Element pk) {
        Element symetricKey = pairing.getG1().newRandomElement().getImmutable();
        Element k = pairing.getZr().newRandomElement().getImmutable();
        Element K = pk.powZn(k).getImmutable();
        PKECipherText pkeCipherText = new PKECipherText();
        pkeCipherText.setC1(g.powZn(k).getImmutable());
        pkeCipherText.setC2( K.mul(symetricKey).getImmutable() );
//        System.out.println(symetricKey);
        try {
            byte[] cipherText = AESCoder.encrypt(symetricKey.toBytes(), message);
            pkeCipherText.setCipherText(cipherText);
        }catch (Exception e){
            e.printStackTrace();
        }

        //需要经过转换，实现CCA

        return pkeCipherText;
    }

    public byte[] elgamalDecrypt(PKECipherText pkeCipherText, Element sk) {
        Element c1 = pkeCipherText.getC1();
        Element c2 = pkeCipherText.getC2();
        Element K = c1.powZn(sk).getImmutable();
        Element symetricKey = c2.div(K).getImmutable();
//        System.out.println(symetricKey);
        byte[] message = null;
        try {
            message = AESCoder.decrypt(symetricKey.toBytes(),pkeCipherText.getCipherText());
        } catch (Exception e) {
            e.printStackTrace();
        }
        return message;
    }

    public static void main(String[] args) {
        Pairing curveParams = PairingFactory.getPairing("a.properties");
        Field G = curveParams.getG1();
        Field Zr = curveParams.getZr();
        PKE pke = new PKE(curveParams);
        List<Element> pk_sk = pke.elgamalGen(curveParams);
        String message = "haohaohahoahoahaohahoahao";

        PKECipherText cipher = pke.elgamalEncrypt(curveParams,message.getBytes(), pk_sk.get(0));
        byte[] res = pke.elgamalDecrypt(cipher, pk_sk.get(1));
        String re =  new String(res);
        if(re.equals(message)){
            System.out.println("pke decrypt success");
        }else{
            System.out.println("pke decrypt fail");
        }

    }
}
