package p3s;

import it.unisa.dia.gas.jpbc.Element;
import p3s.parameters.KeyPair_P3S;
import p3s.parameters.KeyPair_P3S_Sig;
import p3s.parameters.SecretKey_S_P3S;
import p3s.parameters.Signature_P3S;

import java.util.*;

public class P3STest {

    public static void main(String[] args) {
        Params params = new Params("params/MNT224.properties");
        P3S p3s = new P3S(params);
        p3s.parGen();
        KeyPair_P3S keyPair_p3S = p3s.setup();
        KeyPair_P3S_Sig signerKeyPair = p3s.keyGenSig();
        Element[] sanitizerkeyPair = p3s.keyGenSan();
        List<Integer> adm = new ArrayList<>(Arrays.asList(0, 1, 2));
        List<byte[]> msgList = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            byte[] temp = String.valueOf(i + 100).getBytes();
            msgList.add(temp);
        }
        byte[] msg = mergeMultipleArrays(msgList);
        List<byte[]> msgListChg = new ArrayList<>();
        msgListChg.addAll(msgList);
        msgListChg.set(0,"200".getBytes());
        msgListChg.set(1,"201".getBytes());
        byte[] msgChg = mergeMultipleArrays(msgListChg);
        String policy = "1 and 2 and 3";
        String[] attr = new String[]{"1","2","3"};
        Map<String, Long> detailTime = new HashMap<>();
        SecretKey_S_P3S sanAttrKey= p3s.addSan(keyPair_p3S.getPk_p3s(),keyPair_p3S.getSk_p3s(),sanitizerkeyPair[1],attr);
        Signature_P3S signature = p3s.sign(keyPair_p3S.getPk_p3s(), signerKeyPair,msgList, msg, adm, policy,detailTime);
        boolean res = p3s.verify(keyPair_p3S.getPk_p3s(), signerKeyPair.getPk_p3S_sig(), signature,signature.getMsgList() ,signature.getMsg(),detailTime);
        if(res){
            System.out.println("p3s verify ok");
        }
        Signature_P3S signatureChg = p3s.sanitize(keyPair_p3S.getPk_p3s(),signerKeyPair.getPk_p3S_sig(),sanitizerkeyPair,sanAttrKey
                ,signature.getMsgList(),signature.getMsg(),signature,msgListChg,msgChg,detailTime);
        boolean resChg = p3s.verify(keyPair_p3S.getPk_p3s(),signerKeyPair.getPk_p3S_sig(), signatureChg,signatureChg.getMsgList() ,signatureChg.getMsg(),detailTime);

        if(resChg){
            System.out.println("p3s Chg verify ok");
        }
    }

    public static byte[] mergeMultipleArrays(List<byte[]> arrays) {
        int length = 0;
        for (int i = 0; i < arrays.size(); i++) {
            length += arrays.get(i).length;
        }
        int interimLength = 0;
        byte[] result = new byte[length];
        for (int i = 0; i < arrays.size(); i++) {
            System.arraycopy(arrays.get(i), 0, result, interimLength, arrays.get(i).length);
            interimLength += arrays.get(i).length;
        }
        return result;
    }
}
