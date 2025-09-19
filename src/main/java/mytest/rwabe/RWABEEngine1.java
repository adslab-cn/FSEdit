package mytest.rwabe;

import basic.access.AccessControlParameter;
import basic.access.UnsatisfiedAccessControlException;
import basic.access.lsss.lw10.LSSSLW10Engine;
import basic.access.parser.ParserUtils;
import basic.access.parser.PolicySyntaxException;
import basic.utils.PairingUtils;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import it.unisa.dia.gas.jpbc.PairingParameters;
import it.unisa.dia.gas.plaf.jpbc.pairing.PairingFactory;
import it.unisa.dia.gas.plaf.jpbc.pairing.parameters.PropertiesParameters;

import java.io.ByteArrayInputStream;
import java.util.HashMap;
import java.util.Map;

//symetric
public class RWABEEngine1 {
    private static RWABEEngine engine;
    private LSSSLW10Engine accessControlEngine;
    private Element g,u,h,w,v,egg_alpha;
    private Pairing pairing;

    public static RWABEEngine getInstance(){
        if(engine == null){
            engine = new RWABEEngine();
        }
        return engine;
    }

    public Pairing getPairing() {return this.pairing;}

    public MasterSecretKey Setup(String param){
        PairingParameters params = new PropertiesParameters().load(new ByteArrayInputStream(param.getBytes()));
        this.pairing = PairingFactory.getPairing(params);
//        this.pairing = PairingFactory.getPairing(perperties);
        this.accessControlEngine = LSSSLW10Engine.getInstance();
        g = pairing.getG1().newRandomElement().getImmutable();
        h = pairing.getG1().newRandomElement().getImmutable();
        u = pairing.getG1().newRandomElement().getImmutable();
        v = pairing.getG1().newRandomElement().getImmutable();
        w = pairing.getG1().newRandomElement().getImmutable();
        Element alpha = pairing.getZr().newRandomElement().getImmutable();
        egg_alpha = pairing.pairing(g,g).powZn(alpha).getImmutable();
        return new MasterSecretKey(alpha);
    }

    public SecretKey KeyGen(MasterSecretKey msk, String[] A){
        Element r = pairing.getZr().newRandomElement().getImmutable();
        Element K0 = g.powZn(msk.getAlpha()).mul(w.powZn(r)).getImmutable();
        Element K1 = g.powZn(r).getImmutable();
        Map<String, Element> Ks2 = new HashMap<String, Element>();
        Map<String, Element> Ks3 = new HashMap<String, Element>();

        for (String att : A){
            Element elementatt = PairingUtils.MapStringToGroup(pairing, att, PairingUtils.PairingGroupType.Zr);
            Element ri = pairing.getZr().newRandomElement().getImmutable();
            Ks2.put(att,g.powZn(ri).getImmutable());
            Ks3.put(att,(u.powZn(elementatt).mul(h)).powZn(ri).mul(v.powZn(r.negate())).getImmutable());
        }
        return new SecretKey(K0,K1,Ks2,Ks3,A);
    }

    public Ciphertext Encrypt(String accessPolicy,Element m) throws PolicySyntaxException {
        Element s = pairing.getZr().newRandomElement().getImmutable();
        Element C = m.mul(egg_alpha.powZn(s)).getImmutable();
        Element C0 = g.powZn(s).getImmutable();
        Map<String, Element> Cs1 = new HashMap<String, Element>();
        Map<String, Element> Cs2 = new HashMap<String, Element>();
        Map<String, Element> Cs3 = new HashMap<String, Element>();

        int[][] accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(accessPolicy);
        String[] stringRhos = ParserUtils.GenerateRhos(accessPolicy);
        AccessControlParameter accessControlParameter = accessControlEngine.generateAccessControl(accessPolicyIntArrays, stringRhos);
        Map<String, Element> lambdas = accessControlEngine.secretSharing(pairing, s, accessControlParameter);
        int index = 0;
        String[] Am = new String[lambdas.size()];
        for (String rho : lambdas.keySet()) {
            Element elementRho = PairingUtils.MapStringToGroup(pairing, rho, PairingUtils.PairingGroupType.Zr);
            Element t_i = pairing.getZr().newRandomElement().getImmutable();
            Cs1.put(rho,w.powZn(lambdas.get(rho)).mul(v.powZn(t_i)));
            Cs2.put(rho,u.powZn(elementRho).mul(h).powZn(t_i.negate()));
            Cs3.put(rho,g.powZn(t_i));
            Am[index] = rho;
            index++;
        }
        return new Ciphertext(C,C0,Cs1,Cs2,Cs3,accessPolicy);
    }

    public Element Decrypt(SecretKey sk,Ciphertext CT) throws PolicySyntaxException, UnsatisfiedAccessControlException {
        Map<String, Element> Cs1 = CT.Cs1;
        Map<String, Element> Cs2 = CT.Cs2;
        Map<String, Element> Cs3 = CT.Cs3;
        Map<String, Element> Ks2 = sk.Ks2;
        Map<String, Element> Ks3 = sk.Ks3;

        int[][] accessPolicyIntArrays = ParserUtils.GenerateAccessPolicy(CT.accessPolicy);
        String[] stringRhos = ParserUtils.GenerateRhos(CT.accessPolicy);
        AccessControlParameter accessControlParameter = accessControlEngine.generateAccessControl(accessPolicyIntArrays, stringRhos);
        Map<String, Element> omegaElementsMap = accessControlEngine.reconstructOmegas(pairing, sk.A, accessControlParameter);
        Element D = pairing.getGT().newOneElement().getImmutable();
        for (String att : omegaElementsMap.keySet()) {
            Element w_i = omegaElementsMap.get(att);
            D = D.mul((pairing.pairing(Cs1.get(att),sk.K1).mul(pairing.pairing(Cs2.get(att),Ks2.get(att)))
                    .mul(pairing.pairing(Cs3.get(att),Ks3.get(att)))).powZn(w_i)).getImmutable();
        }
        Element B = pairing.pairing(CT.C0,sk.K0).div(D).getImmutable();
        Element m = CT.C.div(B).getImmutable();
        return m;
    }

}
