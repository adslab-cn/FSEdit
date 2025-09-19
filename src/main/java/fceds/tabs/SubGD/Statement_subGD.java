package fceds.tabs.SubGD;

import java.util.List;

public class Statement_subGD {
    private List<Statement> statements_PPE;
    private List<Statement> statements_MME;
    private List<Statement> statements_QE;

    public Statement_subGD(List<Statement> statements_PPE,List<Statement> statements_MME,List<Statement> statements_QE){
        this.statements_PPE = statements_PPE;
        this.statements_MME = statements_MME;
        this.statements_QE = statements_QE;
    }

    public List<Statement> getStatements_PPE() {
        return statements_PPE;
    }

    public List<Statement> getStatements_MME() {
        return statements_MME;
    }

    public List<Statement> getStatements_QE() {
        return statements_QE;
    }
}
