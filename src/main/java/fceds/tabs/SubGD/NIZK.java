package fceds.tabs.SubGD;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;

public class NIZK {
    Element P;
    Element U;
    public NIZK(Pairing pairing){
        this.P = newNonZeroNonOneElement(pairing.getG1());
        Element r = newNonZeroNonOneElement(pairing.getZr());
        this.U = this.P.mulZn(r).getImmutable();
    }

    public Element getP() {
        return P;
    }

    public Element getU() {
        return U;
    }
    public NIZK_Proof generateProof_PPE(Pairing pairing,Element[] a,Element[] s){
        Element theta = pairing.getG1().newZeroElement().getImmutable();
        for(int i=0;i<s.length;i++){
            theta = theta.add(a[i].mulZn(s[i]) ).getImmutable();
        }
        return new NIZK_Proof(null,null,theta);
    }
    public NIZK_Proof generateProof_PPE(Pairing pairing,Element[] a,Element[] s,Element gamma,Element[] Y,Element[] si){
        Element theta = pairing.getG1().newZeroElement().getImmutable();
        for(int i=0;i<s.length;i++){
            theta = theta.add(a[i].mulZn(s[i]) ).getImmutable();
        }
        if(gamma!=null){
            theta = theta.add(   Y[0].mulZn(si[1]).add( Y[1].mulZn(si[0]) )  ).getImmutable();
            theta = theta.add(this.U.mulZn(gamma.mulZn( si[0].mulZn(si[1])  ) )).getImmutable();
        }
        return new NIZK_Proof(null,null,theta);
    }
    public Boolean verify_PPE(Pairing pairing,NIZK_Statement statement,NIZK_Proof proof){
        Element lhs = pairing.getGT().newZeroElement().getImmutable();
        if(statement.getGamma()!=null){
            for(int i=0;i<statement.getA().length;i++){
                lhs = lhs.add( pairing.pairing(statement.getA()[i],proof.getD()[i])).getImmutable();
            }
            lhs  =lhs.add(pairing.pairing(proof.getD()[1],proof.getD()[3])).getImmutable();
        }else {
            for(int i=0;i<statement.getA().length;i++){
                lhs = lhs.add( pairing.pairing(statement.getA()[i],proof.getD()[i])).getImmutable();
            }
        }
        Element rhs = statement.getT().add( pairing.pairing(U,proof.getTheta()) ).getImmutable();
        return lhs.isEqual(rhs);
    }


    public SingleProof_subGD generateProof_QE(Pairing pairing, Statement statement,Vector X, Matrix R, Vector c) {
        Element theta = pairing.getG1().newZeroElement().getImmutable();
        if(statement.getB()!=null){
            Element rb = R.getColumn(0).mul_subGD(statement.getB(),pairing);
            theta = P.mulZn(rb).getImmutable();
        }

        if (statement.getGamma() != null) {
            Vector r_gamma_gammaT = R.getTranspose().multiply(statement.getGamma().add(statement.getGamma().getTranspose())).multiply(X);
            Matrix r_gamma_r = R.getTranspose().multiply(statement.getGamma()).multiply(R);
            theta = theta.add(P.mulZn(r_gamma_gammaT.get(0)))
                    .add(U.mulZn(r_gamma_r.get(0, 0)));
        }
        SingleProof_subGD singleProof = new SingleProof_subGD(new Vector(new Element[]{theta}), c, null);
        return singleProof;
    }

    public SingleProof_subGD generateProof_QE_f(Pairing pairing, Statement statement,Element f, Element r, Vector c) {
        Element rb = statement.getB().get(0).mul(r).getImmutable();
        Element theta = P.mulZn(rb).getImmutable();
        SingleProof_subGD singleProof = new SingleProof_subGD(new Vector(new Element[]{theta}), c, null);
        return singleProof;
    }
    public SingleProof_subGD generateProof_QE_u(Pairing pairing, Statement statement,Element[] x, Element[] r, Vector c) {
        Element theta =pairing.getG1().newZeroElement().getImmutable();
        if(statement.getB()!=null){
            theta = theta.add( P.mulZn(r[0].mulZn(statement.getB().get(0)) ) ).getImmutable();
        }
        Element rt = x[0].mul(r[1]).add( x[1].mul(r[0]) ).getImmutable();
        theta = theta.add( P.mulZn(rt) ).getImmutable();
        theta = theta.add( U.mulZn( r[0].mulZn(r[1])) ).getImmutable();
        SingleProof_subGD singleProof = new SingleProof_subGD(new Vector(new Element[]{theta}), c, null);
        return singleProof;
    }
    public Boolean verify_QE_u(Pairing pairing, Statement statement, SingleProof_subGD proof) {
        Element lhs = pairing.getGT().newZeroElement().getImmutable();
        if(statement.getB()!=null){
            lhs = lhs.add(  pairing.pairing(proof.getC().get(0),P.mulZn(statement.getB().get(0))) ).getImmutable();
        }
        lhs =lhs.add( pairing.pairing(proof.getC().get(0),proof.getC().get(1)) ).getImmutable();
        Element epp = pairing.pairing(P, P.mulZn(statement.getT())).getImmutable();
        Element u_theta = pairing.pairing(U, proof.getTheta().get(0)).getImmutable();
        Element rhs = epp.add( u_theta ).getImmutable();
        Boolean result = lhs.isEqual(rhs);
        return result;
    }

    public Boolean verify_QE(Pairing pairing, Statement statement, SingleProof_subGD proof) {
        Element lhs = pairing.getGT().newZeroElement().getImmutable();
        if(statement.getB()!=null){
            Vector biP = statement.getB().mulZn_subGD(P, pairing);
            lhs = proof.getC().pair(biP, pairing);
        }
        if (statement.getGamma() != null) {
            lhs = lhs.add(proof.getC().pair(statement.getGamma().multiply(proof.getC()), pairing));
        }
        Element epp = pairing.pairing(P, P.mulZn(statement.getT())).getImmutable();
        Element u_theta = pairing.pairing(U, proof.getTheta().get(0)).getImmutable();

        Element rhs = epp.add( u_theta ).getImmutable();
        Boolean result = lhs.isEqual(rhs);
        return result;
    }

    private static Element newNonZeroNonOneElement(Field field) {
        Element returnElement;
        do {
            returnElement = field.newRandomElement();
        } while (returnElement.isZero() || returnElement.isOne());
        return returnElement.getImmutable();
    }
}
