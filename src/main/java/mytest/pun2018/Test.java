package mytest.pun2018;

import basic.access.AccessControlEngine;
import basic.access.AccessControlParameter;
import basic.access.UnsatisfiedAccessControlException;
import basic.access.lsss.LSSSPolicyParameter;
import basic.access.lsss.lw10.LSSSLW10Engine;
import basic.access.parser.ParserUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;

import java.util.HashMap;
import java.util.Map;

public class Test {

    public static void main(String[] args) throws Exception {
        String pairingParameterPath = "params/a_160_512.properties";
        Pairing pairing = PairingFactory.getPairing(pairingParameterPath);
        String accessPolicy ="0 and 1 and (2 or 3) and 4";
        //����
        int[][] accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(accessPolicy);
        String[] attrs = ParserUtils.GenerateRhos(accessPolicy);//���Ա�ɷ�������Ҷ�ӽڵ������
        AccessControlEngine accessControlEngine = LSSSLW10Engine.getInstance() ;
        AccessControlParameter accessControlParameter= accessControlEngine.generateAccessControl(accessPolicyIntArrays, attrs);
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Map<String, Element> lambdas = accessControlEngine.secretSharing(pairing, s, accessControlParameter);
        Element beta = pairing.getZr().newRandomElement().getImmutable();
        Element g = pairing.getG1().newRandomElement().getImmutable();
        Element gBeta = g.powZn(beta).getImmutable();
        LSSSPolicyParameter lsss = (LSSSPolicyParameter)accessControlParameter;
        int nMax = lsss.getColumn();
        Element gAalamda;
        Map<String, Element> temp = new HashMap<String, Element>();
        for(String attr: lambdas.keySet()){
            for(int j=0;j< nMax;j++){
                gAalamda = gBeta.powZn(lambdas.get(attr)).getImmutable();
                String c = attr+String.valueOf(j);
                temp.put(c,gAalamda);
            }
        }
        //�����ع�
        String[] attributeSets = new String[4];
        for(int i =0;i<attributeSets.length;i++){
            attributeSets[i] = String.valueOf(i);
        }
        attributeSets[3] = String.valueOf(4);
        try{
            Map<String, Element> omegaElementsMap = accessControlEngine.reconstructOmegas(pairing,attributeSets, accessControlParameter);
            Element TT = pairing.getG1().newOneElement().getImmutable();
            for(int j=0;j<nMax;j++){
                String c = String.valueOf(j);
                for(String attr:omegaElementsMap.keySet()){
                    Element cc = temp.get(attr+j).powZn(omegaElementsMap.get(attr));
                    TT = TT.mul(cc);
                }
            }
            if(TT.isEqual(gBeta.powZn(s))){
                System.out.println("ok: s");
            }else {
                System.out.println("no: s");
            }

        } catch (UnsatisfiedAccessControlException e) {
            System.out.println("Attributes associated with the ciphertext do not satisfy access policy associated with the secret key.");
//            throw new InvalidCipherTextException("Attributes associated with the ciphertext do not satisfy access policy associated with the secret key.");
        }
    }
}
